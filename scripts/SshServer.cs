// Servidor SSH embutido, usado por serve.ps1 no lugar do sshd do Windows (carregado via Add-Type).
// Roda como o usuario atual: nao instala nada, nao pede administrador e nao abre porta nenhuma
// (as sessoes chegam direto do tunel, como Stream).
// Escrito em C# 5 para compilar no Windows PowerShell 5.1 (.NET Framework 4.5+).
//
// Implementa o necessario para o cliente OpenSSH:
//   troca de chaves  curve25519-sha256            chave do host  rsa-sha2-256 / rsa-sha2-512
//   cifra            aes128-ctr / aes256-ctr      integridade    hmac-sha2-256 / hmac-sha2-512
//   autenticacao     publickey (chaves RSA criadas por NewAccessKey)
//   canais           session: pty-req, env, shell, exec, window-change
// Terminal via ConPTY (Windows 10 1809+). Sem pty (ou sem ConPTY), os processos usam pipes.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace SshTunnel
{
    public sealed class SshServer
    {
        readonly RSACryptoServiceProvider hostKey;
        readonly byte[] hostBlob;
        readonly List<KeyValuePair<byte[], RSACryptoServiceProvider>> accessKeys =
            new List<KeyValuePair<byte[], RSACryptoServiceProvider>>();

        internal string ShellFile = "powershell.exe";
        internal string ShellArgs = "-NoLogo";

        // hostKeyFile: onde a chave do host fica guardada (criada na primeira vez), para o
        // known_hosts de quem conecta nao acusar "chave mudou" a cada execucao.
        public SshServer(string hostKeyFile)
        {
            hostKey = LoadOrCreateHostKey(hostKeyFile);
            hostBlob = RsaBlob(hostKey.ExportParameters(false));
        }

        // Programa usado pelo "shell" interativo (ex.: powershell.exe, pwsh.exe, cmd.exe).
        public void SetShell(string file)
        {
            if (string.IsNullOrEmpty(file)) return;
            ShellFile = file;
            string name = Path.GetFileNameWithoutExtension(file).ToLowerInvariant();
            ShellArgs = name == "powershell" || name == "pwsh" ? "-NoLogo" : "";
        }

        // Impressao digital da chave do host, no mesmo formato que o ssh mostra.
        public string Fingerprint
        {
            get
            {
                using (var sha = SHA256.Create())
                    return "SHA256:" + Convert.ToBase64String(sha.ComputeHash(hostBlob)).TrimEnd('=');
            }
        }

        // Chave publica do host no formato do known_hosts ("ssh-rsa AAAA...").
        public string HostPublicKey
        {
            get { return "ssh-rsa " + Convert.ToBase64String(hostBlob); }
        }

        // Cria e autoriza uma chave de acesso; devolve a chave privada no formato do OpenSSH.
        public string NewAccessKey()
        {
            var rsa = new RSACryptoServiceProvider(2048);
            RSAParameters p = rsa.ExportParameters(true);
            byte[] blob = RsaBlob(p);
            lock (accessKeys) accessKeys.Add(new KeyValuePair<byte[], RSACryptoServiceProvider>(blob, rsa));
            return OpenSshPrivateKey(p, blob, "ssh-tunnel");
        }

        // Atende uma conexao SSH (bytes crus do cliente). log recebe mensagens para o usuario.
        public Func<Stream, Action<string>, Task> Handler
        {
            get { return (s, log) => new SshConnection(this, s, log).Run(); }
        }

        // ------------------------------------------------------------ chaves

        static RSACryptoServiceProvider LoadOrCreateHostKey(string file)
        {
            if (File.Exists(file))
            {
                try
                {
                    var k = new RSACryptoServiceProvider();
                    k.FromXmlString(File.ReadAllText(file));
                    return k;
                }
                catch { } // arquivo invalido: gera outro
            }
            var rsa = new RSACryptoServiceProvider(2048);
            string dir = Path.GetDirectoryName(file);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(file, rsa.ToXmlString(true));
            return rsa;
        }

        internal byte[] HostBlob { get { return hostBlob; } }

        internal byte[] SignHost(string alg, byte[] data)
        {
            byte[] sig;
            lock (hostKey) sig = hostKey.SignData(data, alg == "rsa-sha2-512" ? "SHA512" : "SHA256");
            return new SshWriter().Text(alg).Blob(sig).ToArray();
        }

        internal RSACryptoServiceProvider FindAccessKey(byte[] blob)
        {
            lock (accessKeys)
            {
                foreach (var kv in accessKeys)
                    if (SshConnection.Equal(kv.Key, blob)) return kv.Value;
            }
            return null;
        }

        internal static bool Verify(RSACryptoServiceProvider key, string hash, byte[] data, byte[] sig)
        {
            lock (key)
            {
                int size = key.KeySize / 8;
                if (sig.Length < size)
                {
                    var padded = new byte[size];
                    Buffer.BlockCopy(sig, 0, padded, size - sig.Length, sig.Length);
                    sig = padded;
                }
                try { return key.VerifyData(data, hash, sig); }
                catch (CryptographicException) { return false; }
            }
        }

        static byte[] RsaBlob(RSAParameters p)
        {
            return new SshWriter().Text("ssh-rsa").MPInt(p.Exponent).MPInt(p.Modulus).ToArray();
        }

        // Formato "openssh-key-v1" sem senha (o mesmo que o ssh-keygen gera).
        static string OpenSshPrivateKey(RSAParameters p, byte[] blob, string comment)
        {
            var check = new byte[4];
            using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(check);
            var priv = new SshWriter().Raw(check).Raw(check)
                .Text("ssh-rsa").MPInt(p.Modulus).MPInt(p.Exponent).MPInt(p.D)
                .MPInt(p.InverseQ).MPInt(p.P).MPInt(p.Q).Text(comment);
            for (byte i = 1; priv.Length % 8 != 0; i++) priv.Byte(i);

            byte[] body = new SshWriter().Raw(Encoding.ASCII.GetBytes("openssh-key-v1\0"))
                .Text("none").Text("none").Text("").UInt32(1)
                .Blob(blob).Blob(priv.ToArray()).ToArray();

            string b64 = Convert.ToBase64String(body);
            var sb = new StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n");
            for (int i = 0; i < b64.Length; i += 70)
                sb.Append(b64, i, Math.Min(70, b64.Length - i)).Append('\n');
            return sb.Append("-----END OPENSSH PRIVATE KEY-----\n").ToString();
        }
    }

    // ================================================================ uma conexao SSH

    sealed class SshConnection
    {
        const string ServerIdent = "SSH-2.0-SshTunnel_1.0";
        const int MaxPacket = 256 * 1024;
        const uint LocalWindow = 2 * 1024 * 1024;
        const uint LocalMaxPacket = 32768;
        const int MaxChannels = 64;

        static readonly string[] KexAlgs = { "curve25519-sha256", "curve25519-sha256@libssh.org" };
        static readonly string[] HostKeyAlgs = { "rsa-sha2-512", "rsa-sha2-256" };
        static readonly string[] Ciphers = { "aes128-ctr", "aes256-ctr" };
        static readonly string[] Macs = { "hmac-sha2-256", "hmac-sha2-512" };

        readonly SshServer server;
        readonly Stream stream;
        readonly Action<string> log;
        readonly RandomNumberGenerator rng = RandomNumberGenerator.Create();
        readonly SemaphoreSlim sendLock = new SemaphoreSlim(1, 1);
        readonly Dictionary<uint, SshChannel> channels = new Dictionary<uint, SshChannel>();
        uint nextChannel;

        // leitura (so a tarefa principal le)
        readonly byte[] rbuf = new byte[64 * 1024];
        int rpos, rlen;

        // transporte
        string clientIdent;
        byte[] sessionId, clientKexInit, serverKexInit;
        string[] chosen;            // kex, hostkey, cifra c->s, cifra s->c, mac c->s, mac s->c
        bool kexActive;             // protegido por sendLock
        TaskCompletionSource<bool> kexDone;
        bool extInfo, extInfoSent;
        Keys pendingIn;
        AesCtr inCipher, outCipher;
        HMAC inMac, outMac;
        int inMacLen, outMacLen;
        uint seqIn, seqOut;

        bool authenticated;
        int authFailures;
        volatile bool closed;

        sealed class Keys { public AesCtr Cipher; public HMAC Mac; public int MacLen; }

        public SshConnection(SshServer server, Stream stream, Action<string> log)
        {
            this.server = server;
            this.stream = stream;
            this.log = log ?? (m => { });
        }

        public async Task Run()
        {
            try
            {
                byte[] ident = Encoding.ASCII.GetBytes(ServerIdent + "\r\n");
                await stream.WriteAsync(ident, 0, ident.Length);
                await StartKex();
                clientIdent = await ReadIdent();
                while (true)
                {
                    byte[] p = await ReadPacket();
                    if (p == null || !await Dispatch(p)) break;
                }
            }
            catch (Exception e)
            {
                if (!closed) log("ssh: " + Msg(e));
            }
            finally { Shutdown(); }
        }

        void Shutdown()
        {
            closed = true;
            List<SshChannel> all;
            lock (channels) { all = new List<SshChannel>(channels.Values); channels.Clear(); }
            foreach (SshChannel ch in all) ch.Abort();
            TaskCompletionSource<bool> k = kexDone;
            if (k != null) k.TrySetResult(true);
        }

        // ------------------------------------------------------------ leitura

        async Task<bool> Fill()
        {
            rpos = 0;
            try { rlen = await stream.ReadAsync(rbuf, 0, rbuf.Length); }
            catch (IOException) { rlen = 0; } // conexao derrubada pelo cliente = fim normal
            catch (ObjectDisposedException) { rlen = 0; }
            return rlen > 0;
        }

        async Task<bool> ReadExact(byte[] b, int off, int n)
        {
            while (n > 0)
            {
                if (rpos >= rlen && !await Fill()) return false;
                int k = Math.Min(n, rlen - rpos);
                Buffer.BlockCopy(rbuf, rpos, b, off, k);
                rpos += k; off += k; n -= k;
            }
            return true;
        }

        async Task<string> ReadIdent()
        {
            var line = new List<byte>();
            for (int lines = 0; lines < 50; )
            {
                if (rpos >= rlen && !await Fill()) throw new IOException("conexao encerrada antes do inicio do SSH");
                byte b = rbuf[rpos++];
                if (b != '\n')
                {
                    if (line.Count > 255) throw new IOException("identificacao SSH invalida");
                    line.Add(b);
                    continue;
                }
                string s = Encoding.ASCII.GetString(line.ToArray()).TrimEnd('\r');
                if (s.StartsWith("SSH-2.0-") || s.StartsWith("SSH-1.99-")) return s;
                if (s.StartsWith("SSH-")) throw new IOException("versao de SSH nao suportada: " + s);
                line.Clear();
                lines++;
            }
            throw new IOException("identificacao SSH nao recebida");
        }

        async Task<byte[]> ReadPacket()
        {
            int bs = inCipher != null ? 16 : 8;
            var head = new byte[bs];
            if (!await ReadExact(head, 0, bs)) return null;
            if (inCipher != null) inCipher.Transform(head, 0, bs);
            uint len = ((uint)head[0] << 24) | ((uint)head[1] << 16) | ((uint)head[2] << 8) | head[3];
            if (len < 5 || len > MaxPacket || (len + 4) % bs != 0 || len + 4 < bs)
                throw new IOException("pacote SSH invalido");

            var pkt = new byte[len + 4];
            Buffer.BlockCopy(head, 0, pkt, 0, bs);
            if (!await ReadExact(pkt, bs, pkt.Length - bs)) throw new IOException("conexao interrompida");
            if (inCipher != null) inCipher.Transform(pkt, bs, pkt.Length - bs);
            if (inMac != null)
            {
                var mac = new byte[inMacLen];
                if (!await ReadExact(mac, 0, mac.Length)) throw new IOException("conexao interrompida");
                if (!Equal(mac, ComputeMac(inMac, seqIn, pkt, pkt.Length))) throw new IOException("MAC invalido");
            }
            seqIn++;

            int plen = (int)len - pkt[4] - 1;
            if (plen < 1) throw new IOException("pacote SSH invalido");
            var payload = new byte[plen];
            Buffer.BlockCopy(pkt, 5, payload, 0, plen);
            return payload;
        }

        // ------------------------------------------------------------ escrita

        // Chamar com sendLock adquirido.
        async Task WritePacket(byte[] payload)
        {
            int bs = outCipher != null ? 16 : 8;
            int pad = bs - (5 + payload.Length) % bs;
            if (pad < 4) pad += bs;
            int len = 1 + payload.Length + pad;
            var buf = new byte[4 + len + outMacLen];
            buf[0] = (byte)(len >> 24); buf[1] = (byte)(len >> 16); buf[2] = (byte)(len >> 8); buf[3] = (byte)len;
            buf[4] = (byte)pad;
            Buffer.BlockCopy(payload, 0, buf, 5, payload.Length);
            var padding = new byte[pad];
            rng.GetBytes(padding);
            Buffer.BlockCopy(padding, 0, buf, 5 + payload.Length, pad);
            if (outMac != null)
            {
                byte[] mac = ComputeMac(outMac, seqOut, buf, 4 + len);
                Buffer.BlockCopy(mac, 0, buf, 4 + len, outMacLen);
            }
            if (outCipher != null) outCipher.Transform(buf, 0, 4 + len);
            seqOut++;
            await stream.WriteAsync(buf, 0, buf.Length);
        }

        // Adquire sendLock esperando o fim de uma troca de chaves em andamento.
        async Task AcquireSend()
        {
            while (true)
            {
                await sendLock.WaitAsync();
                if (!kexActive || closed) return;
                Task wait = kexDone.Task;
                sendLock.Release();
                await wait;
            }
        }

        async Task Send(byte[] payload)
        {
            await AcquireSend();
            try
            {
                if (closed) throw new IOException("conexao encerrada");
                await WritePacket(payload);
            }
            finally { sendLock.Release(); }
        }

        // Envio ligado a um canal: descartado se o canal ja foi fechado por nos.
        internal async Task SendOnChannel(SshChannel ch, byte[] payload, bool isClose)
        {
            await AcquireSend();
            try
            {
                if (closed || ch.CloseSent) return;
                if (isClose) ch.CloseSent = true;
                await WritePacket(payload);
            }
            finally { sendLock.Release(); }
        }

        // ------------------------------------------------------------ troca de chaves

        async Task StartKex()
        {
            await sendLock.WaitAsync();
            try
            {
                kexActive = true;
                kexDone = new TaskCompletionSource<bool>();
                var cookie = new byte[16];
                rng.GetBytes(cookie);
                serverKexInit = new SshWriter().Byte(20).Raw(cookie)
                    .Text(string.Join(",", KexAlgs)).Text(string.Join(",", HostKeyAlgs))
                    .Text(string.Join(",", Ciphers)).Text(string.Join(",", Ciphers))
                    .Text(string.Join(",", Macs)).Text(string.Join(",", Macs))
                    .Text("none").Text("none").Text("").Text("")
                    .Bool(false).UInt32(0).ToArray();
                await WritePacket(serverKexInit);
            }
            finally { sendLock.Release(); }
        }

        async Task OnKexInit(byte[] p)
        {
            bool active;
            await sendLock.WaitAsync();
            active = kexActive;
            sendLock.Release();
            if (!active) await StartKex(); // troca de chaves pedida pelo cliente

            clientKexInit = p;
            var r = new SshReader(p, 17); // tipo + cookie
            string[] kex = r.NameList(), host = r.NameList();
            string[] encCS = r.NameList(), encSC = r.NameList(), macCS = r.NameList(), macSC = r.NameList();
            string[] compCS = r.NameList(), compSC = r.NameList();
            if (sessionId == null) extInfo = Array.IndexOf(kex, "ext-info-c") >= 0;
            chosen = new string[]
            {
                Pick(kex, KexAlgs, "troca de chaves"), Pick(host, HostKeyAlgs, "chave do host"),
                Pick(encCS, Ciphers, "cifra"), Pick(encSC, Ciphers, "cifra"),
                Pick(macCS, Macs, "MAC"), Pick(macSC, Macs, "MAC"),
            };
            Pick(compCS, new[] { "none" }, "compressao");
            Pick(compSC, new[] { "none" }, "compressao");
        }

        static string Pick(string[] client, string[] server, string what)
        {
            foreach (string a in client)
                if (Array.IndexOf(server, a) >= 0) return a;
            throw new IOException("nenhum algoritmo de " + what + " em comum com o cliente (" + string.Join(",", client) + ")");
        }

        async Task OnKexEcdhInit(SshReader r)
        {
            if (chosen == null || clientKexInit == null) throw new IOException("troca de chaves fora de ordem");
            byte[] qc = r.Blob();
            if (qc.Length != 32) throw new IOException("chave curve25519 invalida");

            var priv = new byte[32];
            rng.GetBytes(priv);
            byte[] qs = X25519.ScalarMult(priv, X25519.BasePoint);
            byte[] secret = X25519.ScalarMult(priv, qc);
            int acc = 0;
            foreach (byte b in secret) acc |= b;
            if (acc == 0) throw new IOException("chave curve25519 invalida");

            byte[] k = new SshWriter().MPInt(secret).ToArray(); // K ja codificado como mpint
            byte[] hostBlob = server.HostBlob;
            byte[] h;
            using (var sha = SHA256.Create())
                h = sha.ComputeHash(new SshWriter().Text(clientIdent).Text(ServerIdent)
                    .Blob(clientKexInit).Blob(serverKexInit).Blob(hostBlob).Blob(qc).Blob(qs).Raw(k).ToArray());
            if (sessionId == null) sessionId = h;

            byte[] reply = new SshWriter().Byte(31).Blob(hostBlob).Blob(qs).Blob(server.SignHost(chosen[1], h)).ToArray();
            Keys outKeys = MakeKeys(k, h, 'B', 'D', 'F', chosen[3], chosen[5]);
            pendingIn = MakeKeys(k, h, 'A', 'C', 'E', chosen[2], chosen[4]);

            TaskCompletionSource<bool> done = null;
            await sendLock.WaitAsync();
            try
            {
                await WritePacket(reply);
                await WritePacket(new byte[] { 21 }); // NEWKEYS
                outCipher = outKeys.Cipher; outMac = outKeys.Mac; outMacLen = outKeys.MacLen;
                if (extInfo && !extInfoSent)
                {
                    extInfoSent = true;
                    // permite que o cliente assine com rsa-sha2-* (o ssh-rsa/SHA1 vem desligado no OpenSSH)
                    await WritePacket(new SshWriter().Byte(7).UInt32(1)
                        .Text("server-sig-algs").Text("rsa-sha2-256,rsa-sha2-512").ToArray());
                }
                kexActive = false;
                done = kexDone;
                kexDone = null;
            }
            finally { sendLock.Release(); }
            if (done != null) done.TrySetResult(true);
        }

        void OnNewKeys()
        {
            if (pendingIn == null) throw new IOException("NEWKEYS fora de ordem");
            inCipher = pendingIn.Cipher; inMac = pendingIn.Mac; inMacLen = pendingIn.MacLen;
            pendingIn = null;
            clientKexInit = null;
            chosen = null;
        }

        Keys MakeKeys(byte[] k, byte[] h, char ivLetter, char keyLetter, char macLetter, string cipher, string mac)
        {
            int keyLen = cipher == "aes256-ctr" ? 32 : 16;
            int macLen = mac == "hmac-sha2-512" ? 64 : 32;
            byte[] macKey = Derive(k, h, macLetter, macLen);
            return new Keys
            {
                Cipher = new AesCtr(Derive(k, h, keyLetter, keyLen), Derive(k, h, ivLetter, 16)),
                Mac = macLen == 64 ? (HMAC)new HMACSHA512(macKey) : new HMACSHA256(macKey),
                MacLen = macLen,
            };
        }

        byte[] Derive(byte[] k, byte[] h, char letter, int need)
        {
            using (var sha = SHA256.Create())
            {
                var outp = new MemoryStream();
                byte[] block = sha.ComputeHash(new SshWriter().Raw(k).Raw(h).Byte((byte)letter).Raw(sessionId).ToArray());
                outp.Write(block, 0, block.Length);
                while (outp.Length < need)
                {
                    block = sha.ComputeHash(new SshWriter().Raw(k).Raw(h).Raw(outp.ToArray()).ToArray());
                    outp.Write(block, 0, block.Length);
                }
                var result = new byte[need];
                Buffer.BlockCopy(outp.ToArray(), 0, result, 0, need);
                return result;
            }
        }

        static byte[] ComputeMac(HMAC mac, uint seq, byte[] data, int len)
        {
            var buf = new byte[4 + len];
            buf[0] = (byte)(seq >> 24); buf[1] = (byte)(seq >> 16); buf[2] = (byte)(seq >> 8); buf[3] = (byte)seq;
            Buffer.BlockCopy(data, 0, buf, 4, len);
            return mac.ComputeHash(buf);
        }

        // ------------------------------------------------------------ mensagens

        async Task<bool> Dispatch(byte[] p)
        {
            byte type = p[0];
            var r = new SshReader(p, 1);
            switch (type)
            {
                case 1: return false;                     // DISCONNECT
                case 2: case 3: case 4: return true;      // IGNORE, UNIMPLEMENTED, DEBUG
                case 20: await OnKexInit(p); return true; // KEXINIT
                case 30: await OnKexEcdhInit(r); return true;
                case 21: OnNewKeys(); return true;        // NEWKEYS
            }
            if (sessionId == null) throw new IOException("mensagem antes da troca de chaves");

            if (type == 5) // SERVICE_REQUEST
            {
                string svc = r.Text();
                if (svc != "ssh-userauth") throw new IOException("servico nao suportado: " + svc);
                await Send(new SshWriter().Byte(6).Text(svc).ToArray());
                return true;
            }
            if (type == 50) { await OnUserAuth(r); return true; }
            if (!authenticated)
            {
                if (type >= 80) throw new IOException("mensagem antes da autenticacao");
                await Send(new SshWriter().Byte(3).UInt32(seqIn - 1).ToArray());
                return true;
            }

            switch (type)
            {
                case 80: // GLOBAL_REQUEST (ex.: keepalive@openssh.com): nenhum suportado
                    r.Text();
                    if (r.Bool()) await Send(new byte[] { 82 });
                    return true;
                case 90: await OnChannelOpen(r); return true;
                case 93: case 94: case 95: case 96: case 97: case 98: case 99: case 100:
                    await OnChannelMessage(type, r);
                    return true;
            }
            await Send(new SshWriter().Byte(3).UInt32(seqIn - 1).ToArray()); // UNIMPLEMENTED
            return true;
        }

        async Task OnUserAuth(SshReader r)
        {
            if (authenticated) return;
            string user = r.Text(), service = r.Text(), method = r.Text();
            if (service == "ssh-connection" && method == "publickey")
            {
                bool hasSig = r.Bool();
                string alg = r.Text();
                byte[] blob = r.Blob();
                string hash = alg == "rsa-sha2-256" ? "SHA256" : alg == "rsa-sha2-512" ? "SHA512" : null;
                RSACryptoServiceProvider key = hash != null ? server.FindAccessKey(blob) : null;
                if (key != null && !hasSig)
                {
                    await Send(new SshWriter().Byte(60).Text(alg).Blob(blob).ToArray()); // PK_OK
                    return;
                }
                if (key != null)
                {
                    var sr = new SshReader(r.Blob(), 0);
                    string sigAlg = sr.Text();
                    byte[] sig = sr.Blob();
                    byte[] signed = new SshWriter().Blob(sessionId).Byte(50).Text(user).Text(service)
                        .Text("publickey").Bool(true).Text(alg).Blob(blob).ToArray();
                    if (sigAlg == alg && SshServer.Verify(key, hash, signed, sig))
                    {
                        authenticated = true;
                        await Send(new byte[] { 52 }); // SUCCESS
                        log("ssh: '" + user + "' entrou");
                        return;
                    }
                }
            }
            if (method != "none" && ++authFailures > 20) throw new IOException("tentativas de autenticacao demais");
            await Send(new SshWriter().Byte(51).Text("publickey").Bool(false).ToArray()); // FAILURE
        }

        // ------------------------------------------------------------ canais

        async Task OnChannelOpen(SshReader r)
        {
            string type = r.Text();
            uint sender = r.UInt32(), window = r.UInt32(), maxPacket = r.UInt32();
            string error = null;
            SshChannel ch = null;
            if (type != "session") error = "tipo de canal nao suportado: " + type;
            else
            {
                lock (channels)
                {
                    if (channels.Count >= MaxChannels) error = "canais demais";
                    else
                    {
                        ch = new SshChannel(this, nextChannel++, sender, window, maxPacket);
                        channels[ch.LocalId] = ch;
                    }
                }
            }
            if (error != null)
            {
                await Send(new SshWriter().Byte(92).UInt32(sender).UInt32(error.StartsWith("tipo") ? 3u : 4u)
                    .Text(error).Text("").ToArray());
                return;
            }
            await Send(new SshWriter().Byte(91).UInt32(sender).UInt32(ch.LocalId)
                .UInt32(LocalWindow).UInt32(LocalMaxPacket).ToArray());
        }

        async Task OnChannelMessage(byte type, SshReader r)
        {
            uint id = r.UInt32();
            SshChannel ch;
            lock (channels) { if (!channels.TryGetValue(id, out ch)) return; }
            switch (type)
            {
                case 93: ch.AddRemoteWindow(r.UInt32()); break;
                case 94: ch.Input(r.Blob()); break;
                case 95: r.UInt32(); ch.Input(r.Blob(), true); break; // stderr do cliente: descartado
                case 96: ch.InputEof(); break;
                case 97:
                    ch.CloseReceived = true;
                    ch.Abort();
                    await SendOnChannel(ch, new SshWriter().Byte(97).UInt32(ch.RemoteId).ToArray(), true);
                    lock (channels) channels.Remove(id);
                    break;
                case 98:
                    string req = r.Text();
                    bool want = r.Bool();
                    bool ok = ch.Request(req, r);
                    if (want)
                        await SendOnChannel(ch, new SshWriter().Byte(ok ? (byte)99 : (byte)100).UInt32(ch.RemoteId).ToArray(), false);
                    if (ok && (req == "shell" || req == "exec")) Forget(ch.Run());
                    break;
            }
        }

        // Pede ao cliente para aumentar a janela depois que os dados foram consumidos.
        internal void WindowConsumed(SshChannel ch, uint add)
        {
            Forget(SendOnChannel(ch, new SshWriter().Byte(93).UInt32(ch.RemoteId).UInt32(add).ToArray(), false));
        }

        internal void Log(string m) { log(m); }
        internal SshServer Server { get { return server; } }
        internal static uint WindowThreshold { get { return LocalWindow / 2; } }

        // ------------------------------------------------------------ utilitarios

        internal static async void Forget(Task t)
        {
            try { await t; } catch { }
        }

        internal static bool Equal(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }

        internal static string Msg(Exception e)
        {
            while (e.InnerException != null) e = e.InnerException;
            return e.Message;
        }
    }

    // ================================================================ canal "session"

    sealed class SshChannel
    {
        readonly SshConnection conn;
        public readonly uint LocalId, RemoteId;
        readonly uint remoteMaxPacket;
        long remoteWindow;
        TaskCompletionSource<bool> windowWait;
        uint consumed;

        public bool CloseSent, CloseReceived; // CloseSent: protegido pelo sendLock da conexao
        bool aborted;

        bool pty;
        string term = "xterm-256color";
        int cols = 80, rows = 24;
        readonly Dictionary<string, string> env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string command;      // null = shell
        ChildProcess proc;
        Task inputChain = Task.FromResult(true);

        public SshChannel(SshConnection conn, uint localId, uint remoteId, uint window, uint maxPacket)
        {
            this.conn = conn;
            LocalId = localId;
            RemoteId = remoteId;
            remoteWindow = window;
            remoteMaxPacket = Math.Max(1024u, Math.Min(maxPacket, 32768u));
        }

        // Trata um CHANNEL_REQUEST; true = sucesso.
        public bool Request(string req, SshReader r)
        {
            switch (req)
            {
                case "pty-req":
                    term = r.Text();
                    SetSize(r.UInt32(), r.UInt32());
                    pty = proc == null;
                    return pty;
                case "env":
                    string name = r.Text(), value = r.Text();
                    if (name.Length == 0 || name.IndexOf('=') >= 0 || name.IndexOf('\0') >= 0 || value.IndexOf('\0') >= 0) return false;
                    env[name] = value;
                    return true;
                case "window-change":
                    SetSize(r.UInt32(), r.UInt32());
                    ChildProcess p = proc;
                    if (p != null) p.Resize(cols, rows);
                    return true;
                case "shell":
                case "exec":
                    if (proc != null) return false;
                    command = req == "exec" ? r.Text() : null;
                    return Start();
                default:
                    return false; // subsystem (sftp), x11, agent, signal...
            }
        }

        // 0 = o cliente nao sabe o tamanho (ex.: ssh -tt com entrada redirecionada)
        void SetSize(uint c, uint r)
        {
            cols = c == 0 ? 80 : (int)Math.Min(c, 1000);
            rows = r == 0 ? 24 : (int)Math.Min(r, 1000);
        }

        bool Start()
        {
            string file, args;
            if (command != null) { file = "cmd.exe"; args = "/d /s /c \"" + command + "\""; }
            else if (pty) { file = conn.Server.ShellFile; args = conn.Server.ShellArgs; }
            else { file = "cmd.exe"; args = "/d"; }

            if (pty && term.Length > 0) env["TERM"] = term;
            try
            {
                if (pty)
                {
                    try { proc = ChildProcess.StartPty(file, args, env, cols, rows); }
                    catch (EntryPointNotFoundException)
                    {
                        conn.Log("ssh: este Windows nao tem ConPTY; usando terminal simples");
                        pty = false;
                    }
                }
                if (proc == null) proc = ChildProcess.StartPiped(file, args, env);
            }
            catch (Exception e)
            {
                conn.Log("ssh: nao foi possivel iniciar '" + file + "': " + SshConnection.Msg(e));
                return false;
            }
            conn.Log("ssh: " + (command != null ? "comando: " + Shorten(command) : "terminal " + Path.GetFileName(file)) +
                     (pty ? "" : " (sem pty)"));
            return true;
        }

        static string Shorten(string s)
        {
            s = s.Replace('\r', ' ').Replace('\n', ' ');
            return s.Length > 60 ? s.Substring(0, 57) + "..." : s;
        }

        // Liga a saida do processo ao canal e encerra o canal quando o processo termina.
        public async Task Run()
        {
            ChildProcess p = proc;
            try
            {
                Task output = PumpAsync(p.Output, false);
                Task error = p.Error != null ? PumpAsync(p.Error, true) : Task.FromResult(true);
                int code = await p.Exited;
                p.AfterExit(); // ConPTY: fecha o pseudo console para o resto da saida chegar
                Task all = Task.WhenAll(output, error);
                if (await Task.WhenAny(all, Task.Delay(3000)) != all)
                {
                    p.Kill(); // processos filhos segurando a saida aberta
                    await all;
                }
                await conn.SendOnChannel(this, new SshWriter().Byte(98).UInt32(RemoteId).Text("exit-status")
                    .Bool(false).UInt32((uint)code).ToArray(), false);
                await conn.SendOnChannel(this, new SshWriter().Byte(96).UInt32(RemoteId).ToArray(), false);
                await conn.SendOnChannel(this, new SshWriter().Byte(97).UInt32(RemoteId).ToArray(), true);
            }
            catch (Exception e) { conn.Log("ssh: canal " + LocalId + ": " + SshConnection.Msg(e)); }
            finally { p.Dispose(); }
        }

        // Le a saida do processo numa thread propria (leitura de pipe e bloqueante).
        Task PumpAsync(Stream s, bool stderr)
        {
            return Task.Factory.StartNew(() =>
            {
                var buf = new byte[32768];
                try
                {
                    while (true)
                    {
                        int n = s.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        SendData(buf, n, stderr).Wait();
                    }
                }
                catch { }
            }, TaskCreationOptions.LongRunning);
        }

        async Task SendData(byte[] buf, int count, bool stderr)
        {
            int off = 0;
            while (off < count)
            {
                int n = 0;
                Task wait = null;
                lock (this)
                {
                    if (aborted) return;
                    if (remoteWindow > 0)
                    {
                        n = (int)Math.Min(Math.Min(count - off, remoteWindow), remoteMaxPacket);
                        remoteWindow -= n;
                    }
                    else
                    {
                        windowWait = new TaskCompletionSource<bool>();
                        wait = windowWait.Task;
                    }
                }
                if (wait != null) { await wait; continue; }
                var w = new SshWriter().Byte(stderr ? (byte)95 : (byte)94).UInt32(RemoteId);
                if (stderr) w.UInt32(1);
                await conn.SendOnChannel(this, w.Blob(buf, off, n).ToArray(), false);
                off += n;
            }
        }

        public void AddRemoteWindow(uint n)
        {
            TaskCompletionSource<bool> w;
            lock (this)
            {
                remoteWindow += n;
                w = windowWait;
                windowWait = null;
            }
            if (w != null) w.TrySetResult(true);
        }

        // Dados do cliente para o processo, em ordem, sem travar a leitura da conexao.
        public void Input(byte[] data, bool discard = false)
        {
            ChildProcess p = proc;
            lock (this)
            {
                inputChain = inputChain.ContinueWith(t =>
                {
                    if (!discard && p != null && !aborted)
                    {
                        try { p.Input.Write(data, 0, data.Length); p.Input.Flush(); }
                        catch { }
                    }
                    Consumed((uint)data.Length);
                });
            }
        }

        public void InputEof()
        {
            ChildProcess p = proc;
            if (p == null) return;
            lock (this)
            {
                inputChain = inputChain.ContinueWith(t => { try { p.Input.Close(); } catch { } });
            }
        }

        void Consumed(uint n)
        {
            uint add = 0;
            lock (this)
            {
                consumed += n;
                if (consumed >= SshConnection.WindowThreshold) { add = consumed; consumed = 0; }
            }
            if (add > 0) conn.WindowConsumed(this, add);
        }

        // Canal fechado ou conexao caiu: mata o processo e libera quem espera janela.
        public void Abort()
        {
            TaskCompletionSource<bool> w;
            lock (this)
            {
                aborted = true;
                w = windowWait;
                windowWait = null;
            }
            if (w != null) w.TrySetResult(true);
            ChildProcess p = proc;
            if (p != null) p.Kill();
        }
    }

    // ================================================================ processos

    abstract class ChildProcess : IDisposable
    {
        public Stream Input, Output, Error;
        public Task<int> Exited;
        protected IntPtr job;

        public virtual void Resize(int cols, int rows) { }
        public virtual void AfterExit() { }

        public void Kill()
        {
            IntPtr j = job;
            if (j != IntPtr.Zero) Native.TerminateJobObject(j, 1);
        }

        public virtual void Dispose()
        {
            IntPtr j = Interlocked.Exchange(ref job, IntPtr.Zero);
            if (j != IntPtr.Zero) Native.CloseHandle(j); // fecha o job = mata o que sobrou da arvore
            foreach (Stream s in new[] { Input, Output, Error })
                if (s != null) { try { s.Dispose(); } catch { } }
        }

        static string Home
        {
            get { return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile); }
        }

        static string Quote(string file)
        {
            return file.IndexOf(' ') >= 0 && !file.StartsWith("\"") ? "\"" + file + "\"" : file;
        }

        // ---- sem pty: pipes normais (stdout e stderr separados)
        public static ChildProcess StartPiped(string file, string args, IDictionary<string, string> env)
        {
            var psi = new ProcessStartInfo(file, args)
            {
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = Home,
            };
            foreach (var kv in env) psi.EnvironmentVariables[kv.Key] = kv.Value;
            var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
            var exited = new TaskCompletionSource<int>();
            p.Exited += (s, e) => { try { exited.TrySetResult(p.ExitCode); } catch { exited.TrySetResult(-1); } };
            p.Start();
            var c = new PipedChild { process = p };
            c.job = Native.NewJob();
            if (c.job != IntPtr.Zero) Native.AssignProcessToJobObject(c.job, p.Handle);
            c.Input = p.StandardInput.BaseStream;
            c.Output = p.StandardOutput.BaseStream;
            c.Error = p.StandardError.BaseStream;
            c.Exited = exited.Task;
            return c;
        }

        sealed class PipedChild : ChildProcess
        {
            public Process process;
            public override void Dispose() { base.Dispose(); process.Dispose(); }
        }

        // ---- com pty: ConPTY
        public static ChildProcess StartPty(string file, string args, IDictionary<string, string> env, int cols, int rows)
        {
            SafeFileHandle inRead, inWrite, outRead, outWrite;
            if (!Native.CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0)) throw new Win32Exception();
            if (!Native.CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0)) { inRead.Dispose(); inWrite.Dispose(); throw new Win32Exception(); }

            IntPtr hpc;
            int hr;
            try { hr = Native.CreatePseudoConsole(Native.Size(cols, rows), inRead, outWrite, 0, out hpc); }
            catch { inRead.Dispose(); inWrite.Dispose(); outRead.Dispose(); outWrite.Dispose(); throw; }
            inRead.Dispose();
            outWrite.Dispose();
            if (hr != 0) { inWrite.Dispose(); outRead.Dispose(); throw Marshal.GetExceptionForHR(hr); }

            var c = new PtyChild { hpc = hpc };
            IntPtr attrs = IntPtr.Zero, envBlock = IntPtr.Zero;
            try
            {
                IntPtr size = IntPtr.Zero;
                Native.InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                attrs = Marshal.AllocHGlobal(size);
                if (!Native.InitializeProcThreadAttributeList(attrs, 1, 0, ref size)) throw new Win32Exception();
                if (!Native.UpdateProcThreadAttribute(attrs, 0, (IntPtr)Native.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                        hpc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                    throw new Win32Exception();

                var si = new Native.STARTUPINFOEX();
                si.StartupInfo.cb = Marshal.SizeOf(typeof(Native.STARTUPINFOEX));
                // sem isso o processo pode herdar a saida redirecionada do pai em vez do pseudo console
                si.StartupInfo.dwFlags = Native.STARTF_USESTDHANDLES;
                si.lpAttributeList = attrs;

                envBlock = Marshal.StringToHGlobalUni(EnvironmentBlock(env));
                Native.PROCESS_INFORMATION pi;
                if (!Native.CreateProcess(null, new StringBuilder(Quote(file) + (args.Length > 0 ? " " + args : "")),
                        IntPtr.Zero, IntPtr.Zero, false,
                        Native.EXTENDED_STARTUPINFO_PRESENT | Native.CREATE_UNICODE_ENVIRONMENT | Native.CREATE_SUSPENDED,
                        envBlock, Home, ref si, out pi))
                    throw new Win32Exception();

                c.process = pi.hProcess;
                c.job = Native.NewJob();
                if (c.job != IntPtr.Zero) Native.AssignProcessToJobObject(c.job, pi.hProcess);
                Native.ResumeThread(pi.hThread);
                Native.CloseHandle(pi.hThread);
            }
            catch
            {
                Native.ClosePseudoConsole(hpc);
                inWrite.Dispose();
                outRead.Dispose();
                throw;
            }
            finally
            {
                if (attrs != IntPtr.Zero) { Native.DeleteProcThreadAttributeList(attrs); Marshal.FreeHGlobal(attrs); }
                if (envBlock != IntPtr.Zero) Marshal.FreeHGlobal(envBlock);
            }

            c.Input = new FileStream(inWrite, FileAccess.Write, 1);
            c.Output = new FileStream(outRead, FileAccess.Read, 1);
            var exited = new TaskCompletionSource<int>();
            IntPtr hProcess = c.process;
            ThreadPool.RegisterWaitForSingleObject(new ProcessWaitHandle(hProcess), (state, timedOut) =>
            {
                uint code;
                exited.TrySetResult(Native.GetExitCodeProcess(hProcess, out code) ? (int)code : -1);
            }, null, -1, true);
            c.Exited = exited.Task;
            return c;
        }

        static string EnvironmentBlock(IDictionary<string, string> extra)
        {
            var all = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry e in Environment.GetEnvironmentVariables())
                all[(string)e.Key] = (string)e.Value;
            foreach (var kv in extra) all[kv.Key] = kv.Value;
            var sb = new StringBuilder();
            foreach (var kv in all) sb.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            return sb.Append('\0').ToString();
        }

        sealed class ProcessWaitHandle : WaitHandle
        {
            public ProcessWaitHandle(IntPtr h) { SafeWaitHandle = new SafeWaitHandle(h, false); }
        }

        sealed class PtyChild : ChildProcess
        {
            public IntPtr hpc, process;
            readonly object gate = new object();

            public override void Resize(int cols, int rows)
            {
                lock (gate) { if (hpc != IntPtr.Zero) Native.ResizePseudoConsole(hpc, Native.Size(cols, rows)); }
            }

            public override void AfterExit()
            {
                IntPtr h;
                lock (gate) { h = hpc; hpc = IntPtr.Zero; }
                // ClosePseudoConsole espera a saida ser lida: roda fora daqui
                if (h != IntPtr.Zero) Task.Run(() => Native.ClosePseudoConsole(h));
            }

            public override void Dispose()
            {
                AfterExit();
                base.Dispose();
                IntPtr p = Interlocked.Exchange(ref process, IntPtr.Zero);
                if (p != IntPtr.Zero) Native.CloseHandle(p);
            }
        }
    }

    static class Native
    {
        public const int STARTF_USESTDHANDLES = 0x100;
        public const uint EXTENDED_STARTUPINFO_PRESENT = 0x80000, CREATE_UNICODE_ENVIRONMENT = 0x400, CREATE_SUSPENDED = 0x4;
        public const int PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x20016;

        [StructLayout(LayoutKind.Sequential)]
        public struct STARTUPINFO
        {
            public int cb;
            public IntPtr lpReserved, lpDesktop, lpTitle;
            public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
            public short wShowWindow, cbReserved2;
            public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }

        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass, SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct IO_COUNTERS { public ulong a, b, c, d, e, f; }

        [StructLayout(LayoutKind.Sequential)]
        struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
        }

        // COORD { short X; short Y; } passado por valor
        public static int Size(int cols, int rows)
        {
            cols = Math.Max(1, Math.Min(cols, short.MaxValue));
            rows = Math.Max(1, Math.Min(rows, short.MaxValue));
            return (rows << 16) | cols;
        }

        [DllImport("kernel32.dll")]
        public static extern int CreatePseudoConsole(int size, SafeFileHandle hInput, SafeFileHandle hOutput, uint dwFlags, out IntPtr phPC);
        [DllImport("kernel32.dll")]
        public static extern int ResizePseudoConsole(IntPtr hPC, int size);
        [DllImport("kernel32.dll")]
        public static extern void ClosePseudoConsole(IntPtr hPC);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CreatePipe(out SafeFileHandle hReadPipe, out SafeFileHandle hWritePipe, IntPtr lpPipeAttributes, int nSize);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);
        [DllImport("kernel32.dll")]
        public static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "CreateProcessW")]
        public static extern bool CreateProcess(string lpApplicationName, StringBuilder lpCommandLine, IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);
        [DllImport("kernel32.dll")]
        public static extern uint ResumeThread(IntPtr hThread);
        [DllImport("kernel32.dll")]
        public static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);
        [DllImport("kernel32.dll")]
        public static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern IntPtr CreateJobObject(IntPtr lpJobAttributes, string lpName);
        [DllImport("kernel32.dll")]
        static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int cbInfo);
        [DllImport("kernel32.dll")]
        public static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);
        [DllImport("kernel32.dll")]
        public static extern bool TerminateJobObject(IntPtr hJob, uint exitCode);

        // Job que mata todos os processos de dentro quando o handle e fechado.
        public static IntPtr NewJob()
        {
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return job;
            var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
            info.BasicLimitInformation.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            SetInformationJobObject(job, 9, ref info, Marshal.SizeOf(typeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION)));
            return job;
        }
    }

    // ================================================================ codificacao SSH

    sealed class SshWriter
    {
        readonly MemoryStream ms = new MemoryStream();
        public long Length { get { return ms.Length; } }
        public SshWriter Byte(byte b) { ms.WriteByte(b); return this; }
        public SshWriter Bool(bool b) { ms.WriteByte(b ? (byte)1 : (byte)0); return this; }
        public SshWriter UInt32(uint v)
        {
            ms.WriteByte((byte)(v >> 24)); ms.WriteByte((byte)(v >> 16)); ms.WriteByte((byte)(v >> 8)); ms.WriteByte((byte)v);
            return this;
        }
        public SshWriter Raw(byte[] b) { ms.Write(b, 0, b.Length); return this; }
        public SshWriter Blob(byte[] b) { return Blob(b, 0, b.Length); }
        public SshWriter Blob(byte[] b, int off, int n) { UInt32((uint)n); ms.Write(b, off, n); return this; }
        public SshWriter Text(string s) { return Blob(Encoding.UTF8.GetBytes(s)); }
        // inteiro sem sinal big-endian -> mpint
        public SshWriter MPInt(byte[] v)
        {
            int i = 0;
            while (i < v.Length && v[i] == 0) i++;
            int n = v.Length - i;
            bool pad = n > 0 && (v[i] & 0x80) != 0;
            UInt32((uint)(n + (pad ? 1 : 0)));
            if (pad) ms.WriteByte(0);
            ms.Write(v, i, n);
            return this;
        }
        public byte[] ToArray() { return ms.ToArray(); }
    }

    sealed class SshReader
    {
        readonly byte[] d;
        int p;
        public SshReader(byte[] data, int offset) { d = data; p = offset; }
        void Need(long n) { if (n < 0 || p + n > d.Length) throw new IOException("mensagem SSH invalida"); }
        public byte Byte() { Need(1); return d[p++]; }
        public bool Bool() { return Byte() != 0; }
        public uint UInt32()
        {
            Need(4);
            uint v = ((uint)d[p] << 24) | ((uint)d[p + 1] << 16) | ((uint)d[p + 2] << 8) | d[p + 3];
            p += 4;
            return v;
        }
        public byte[] Blob()
        {
            uint n = UInt32();
            Need(n);
            var b = new byte[n];
            Buffer.BlockCopy(d, p, b, 0, (int)n);
            p += (int)n;
            return b;
        }
        public string Text() { return Encoding.UTF8.GetString(Blob()); }
        public string[] NameList()
        {
            string s = Text();
            return s.Length == 0 ? new string[0] : s.Split(',');
        }
    }

    // ================================================================ criptografia

    sealed class AesCtr
    {
        readonly ICryptoTransform aes;
        readonly byte[] counter;
        byte[] stream = new byte[0];
        int pos;

        public AesCtr(byte[] key, byte[] iv)
        {
            Aes a = Aes.Create();
            a.Mode = CipherMode.ECB;
            a.Padding = PaddingMode.None;
            a.Key = key;
            aes = a.CreateEncryptor();
            counter = (byte[])iv.Clone();
        }

        public void Transform(byte[] b, int off, int len)
        {
            int i = 0;
            while (i < len)
            {
                if (pos >= stream.Length) NextKeystream(len - i);
                int n = Math.Min(len - i, stream.Length - pos);
                for (int j = 0; j < n; j++) b[off + i + j] ^= stream[pos + j];
                pos += n;
                i += n;
            }
        }

        // gera o keystream de varios blocos de uma vez
        void NextKeystream(int need)
        {
            int blocks = Math.Max(1, (need + 15) / 16);
            var ctrs = new byte[blocks * 16];
            for (int k = 0; k < blocks; k++)
            {
                Buffer.BlockCopy(counter, 0, ctrs, k * 16, 16);
                for (int j = 15; j >= 0 && ++counter[j] == 0; j--) { }
            }
            stream = new byte[ctrs.Length];
            aes.TransformBlock(ctrs, 0, ctrs.Length, stream, 0);
            pos = 0;
        }
    }

    // X25519 (RFC 7748), adaptado do TweetNaCl (dominio publico).
    static class X25519
    {
        public static readonly byte[] BasePoint = Base();
        static readonly long[] _121665 = { 0xDB41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

        static byte[] Base() { var b = new byte[32]; b[0] = 9; return b; }

        static void Car(long[] o)
        {
            for (int i = 0; i < 16; i++)
            {
                o[i] += 1L << 16;
                long c = o[i] >> 16;
                o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + 37 * (c - 1) * (i == 15 ? 1 : 0);
                o[i] -= c << 16;
            }
        }

        static void Sel(long[] p, long[] q, long b)
        {
            long c = ~(b - 1);
            for (int i = 0; i < 16; i++) { long t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
        }

        static void Pack(byte[] o, long[] n)
        {
            var m = new long[16];
            var t = (long[])n.Clone();
            Car(t); Car(t); Car(t);
            for (int j = 0; j < 2; j++)
            {
                m[0] = t[0] - 0xffed;
                for (int i = 1; i < 15; i++)
                {
                    m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                    m[i - 1] &= 0xffff;
                }
                m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
                long b = (m[15] >> 16) & 1;
                m[14] &= 0xffff;
                Sel(t, m, 1 - b);
            }
            for (int i = 0; i < 16; i++) { o[2 * i] = (byte)t[i]; o[2 * i + 1] = (byte)(t[i] >> 8); }
        }

        static void Unpack(long[] o, byte[] n)
        {
            for (int i = 0; i < 16; i++) o[i] = n[2 * i] + ((long)n[2 * i + 1] << 8);
            o[15] &= 0x7fff;
        }

        static void A(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] + b[i]; }
        static void Z(long[] o, long[] a, long[] b) { for (int i = 0; i < 16; i++) o[i] = a[i] - b[i]; }

        static void M(long[] o, long[] a, long[] b)
        {
            var t = new long[31];
            for (int i = 0; i < 16; i++)
                for (int j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
            for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
            for (int i = 0; i < 16; i++) o[i] = t[i];
            Car(o); Car(o);
        }

        static void Inv(long[] o, long[] i)
        {
            var c = (long[])i.Clone();
            for (int a = 253; a >= 0; a--)
            {
                M(c, c, c);
                if (a != 2 && a != 4) M(c, c, i);
            }
            Array.Copy(c, o, 16);
        }

        public static byte[] ScalarMult(byte[] n, byte[] p)
        {
            var z = (byte[])n.Clone();
            z[31] = (byte)((n[31] & 127) | 64);
            z[0] &= 248;
            var x = new long[16];
            Unpack(x, p);
            long[] a = new long[16], b = (long[])x.Clone(), c = new long[16], d = new long[16], e = new long[16], f = new long[16];
            a[0] = d[0] = 1;
            for (int i = 254; i >= 0; --i)
            {
                long r = (z[i >> 3] >> (i & 7)) & 1;
                Sel(a, b, r); Sel(c, d, r);
                A(e, a, c); Z(a, a, c); A(c, b, d); Z(b, b, d);
                M(d, e, e); M(f, a, a); M(a, c, a); M(c, b, e);
                A(e, a, c); Z(a, a, c); M(b, a, a); Z(c, d, f);
                M(a, c, _121665); A(a, a, d); M(c, c, a); M(a, d, f);
                M(d, b, x); M(b, e, e);
                Sel(a, b, r); Sel(c, d, r);
            }
            Inv(c, c);
            M(a, a, c);
            var q = new byte[32];
            Pack(q, a);
            return q;
        }
    }
}
