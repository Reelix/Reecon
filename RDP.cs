using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Reecon;

public class RDP
{
    // TODO: Refactor
    public static (string PortName, string PortData) GetInfo(string target, int port)
    {
        var sb = new StringBuilder();

        try
        {
            using var tcp = new TcpClient();
            tcp.ReceiveTimeout = 5000;
            tcp.SendTimeout = 5000;
            tcp.Connect(target, port);
            using var netStream = tcp.GetStream();

            // 1. Send RDP Connection Request
            netStream.Write(RdpNegReq, 0, RdpNegReq.Length);

            // 2. Read RDP Connection Confirm (19 bytes)
            byte[] negResp = new byte[19];
            int read = netStream.Read(negResp, 0, negResp.Length);
            if (read < 19)
            {
                return ("RDP", "Failed reading RDP Neg Confirm.");
            }

            // 3. Upgrade TCP connection to TLS
            using var sslStream = new SslStream(netStream, false, (sender, cert, chain, errors) => true);
            sslStream.AuthenticateAsClient(target);

            // 4. Extract Certificate Info
            if (sslStream.RemoteCertificate != null)
            {
                using var cert = new X509Certificate2(sslStream.RemoteCertificate);
                string commonName = cert.GetNameInfo(X509NameType.DnsName, false);
                if (string.IsNullOrEmpty(commonName))
                {
                    commonName = cert.GetNameInfo(X509NameType.SimpleName, false);
                }

                sb.AppendLine($"- Common Name: {commonName}");
            }

            // 5. Send CredSSP TSRequest (NTLM Negotiate) over the encrypted TLS stream
            sslStream.Write(TsRequestNtlmNegotiate, 0, TsRequestNtlmNegotiate.Length);

            // 6. Read NTLM Challenge response
            byte[] buffer = new byte[4096];
            int bytesRead = sslStream.Read(buffer, 0, buffer.Length);

            // 7. Parse NTLM info (OS Build, Domain, Computer Name)
            ParseNtlmChallenge(buffer.AsSpan(0, bytesRead), sb);
        }
        catch (Exception ex)
        {
            sb.AppendLine($"Error: {ex.Message}");
        }

        return ("RDP", sb.ToString().TrimEnd());
    }
    
    // https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpbcgr/
    // 2.2.1.1 Client X.224 Connection Request PDU
    private static readonly byte[] RdpNegReq =
    [
        // tpktHeader
        // Version 3
        0x03, 
        // Reserved
        0x00,
        // length 19 (0x0013) (RdpNegReq.Len)
        0x00, 0x13,
        
        // x224Crq -> X.224 Connection Request - 7 bytes
        // Len 14
        0x0e,
        // TPDU Code of 0x0e -> CR / Connection Request 
        0xe0,
        // DST-REF
        0x00, 0x00,
        // SRC-REF
        0x00, 0x00,
        // Class / Options	Transport Protocol Class 0
        0x00, 
        
        // routingToken / cookie are optional
        
        // rdpNegReq
        // Type 1
        0x01,
        // Flags
        0x00,
        // length (8 bytes)
        0x08, 0x00, 
        
        // requestedProtocols -> PROTOCOL_SSL | PROTOCOL_RDP
        0x03, 0x00, 0x00, 0x00
        
        // rdpCorrelationInfo is optional
    ];

    // ASN.1 TSRequest wrapping an NTLMSSP Negotiate (Type 1) token
    private static readonly byte[] TsRequestNtlmNegotiate =
    [
        0x30, 0x37, 0xa0, 0x03, 0x02, 0x01, 0x06, 0xa1, 
        0x30, 0x30, 0x2e, 0x30, 0x2c, 0xa0, 0x2a, 0x04, 
        0x28, 
        // NTLMSSP Negotiate Packet (Type 1)
        0x4e, 0x54, 0x4c, 0x4d, 0x53, 0x53, 0x50, 0x00, // "NTLMSSP\0"
        0x01, 0x00, 0x00, 0x00,                         // Type: 1 (Negotiate)
        0xb7, 0x82, 0x08, 0xe2,                         // Flags
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Domain (len 0, offset 0)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Workstation (len 0, offset 0)
        0x0a, 0x00, 0xba, 0x47, 0x00, 0x00, 0x00, 0x0f  // OS Version: 10.0.18362
    ];
    
    private static void ParseNtlmChallenge(ReadOnlySpan<byte> data, StringBuilder sb)
    {
        // Search for the "NTLMSSP\0" signature
        ReadOnlySpan<byte> ntlmSig = "NTLMSSP\0"u8;
        int ntlmIndex = data.IndexOf(ntlmSig);
        if (ntlmIndex == -1) return;

        ReadOnlySpan<byte> ntlm = data[ntlmIndex..];
        if (ntlm.Length < 48) return;

        // Check Type 2 (Challenge)
        int messageType = BitConverter.ToInt32(ntlm.Slice(8, 4));
        if (messageType != 2) return;

        // OS Version (Bytes 48-55)
        byte major = ntlm[48];
        byte minor = ntlm[49];
        ushort build = BitConverter.ToUInt16(ntlm.Slice(50, 2));
        sb.AppendLine($"- OS Version: {major}.{minor} (Build {build})");
        
        // Oof
        /*
           Operating System Era	Base OS Version	Major Build Numbers	Windows Client (Desktop) Edition	Windows Server Edition
           Windows 7 / Server 2008 R2	6.1	7600 – 7601	Windows 7	Windows Server 2008 R2
           Windows 8 / Server 2012	6.2	9200	Windows 8	Windows Server 2012
           Windows 8.1 / Server 2012 R2	6.3	9600	Windows 8.1	Windows Server 2012 R2
           Windows 10 / Server 2016	10.0	14393	Windows 10 (Version 1607)	Windows Server 2016
           Windows 10 / Server 2019	10.0	17763	Windows 10 (Version 1809)	Windows Server 2019
           Windows 10 Final Cycles	10.0	19041 – 19045	Windows 10 (Versions 20H1 – 22H2)	(None - Server stayed on 17763 / moved to 20348)
           Server 2022 Fork (Iron)	10.0	20348	None (Existed as a dev branch only)	Windows Server 2022
           Windows 11 Initial Cycles	10.0	22000 – 22631	Windows 11 (Versions 21H2 – 23H2)	(None - Server stayed on 20348)
           Server Annual Channel (Zinc)	10.0	25398	None (Existed as a dev branch only)	Windows Server (Version 23H2)
           Windows 11 / Server 2025	10.0	26100	Windows 11 (Version 24H2)	Windows Server 2025 [4]
         */

        // Target Info (AV_PAIRS)
        int targetInfoLen = BitConverter.ToUInt16(ntlm.Slice(40, 2));
        int targetInfoOffset = BitConverter.ToInt32(ntlm.Slice(44, 4));

        if (targetInfoOffset + targetInfoLen <= ntlm.Length)
        {
            var avPairs = ntlm.Slice(targetInfoOffset, targetInfoLen);
            int pos = 0;
            while (pos + 4 <= avPairs.Length)
            {
                ushort avId = BitConverter.ToUInt16(avPairs.Slice(pos, 2));
                ushort avLen = BitConverter.ToUInt16(avPairs.Slice(pos + 2, 2));
                pos += 4;

                if (avId == 0) break; // MsvAvEOL (End of list)
                if (pos + avLen > avPairs.Length) break;

                string val = Encoding.Unicode.GetString(avPairs.Slice(pos, avLen));
                switch (avId)
                {
                    case 1: sb.AppendLine($"- NetBIOS Computer Name: {val}"); break;
                    case 2: sb.AppendLine($"- NetBIOS Domain Name: {val}"); break;
                    case 3: sb.AppendLine($"- DNS Computer Name: {val}"); break;
                    case 4: sb.AppendLine($"- DNS Domain Name: {val}"); break;
                }
                pos += avLen;
            }
        }
    }
}