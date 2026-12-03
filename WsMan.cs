using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace Reecon
{
    internal static class WsMan // DMTF (Distributed Management Task Force) WS-Management (Commonly the Windows Branded WinRM)
    {
        public static (string PortName, string PortData) GetInfo(string ip, int port)
        {
            string returnInfo = "";
            string portName = "";

            // Needs more testing
            WebHeaderCollection requestHeaders = new() { { "Content-Type", "application/soap+xml;charset=UTF-8" } };

            // To Test: CSL Potato (CyberSecLabs no longer seems to exist, so...)
            byte[] byteData = Encoding.ASCII.GetBytes("dsadsasa");

            try
            {
                Web.UploadDataResult result = Web.UploadData(port == 5986 ? $"https://{ip}:{port}/wsman" : $"http://{ip}:{port}/wsman", byteData);

                // WinRM Found (responds with 401 Unauthorized + WWW-Authenticate)
                if (result.StatusCode == HttpStatusCode.Unauthorized)
                {
                    portName = "WinRM";
                    // Remove some non-important ones
                    result.ResponseHeaders.Remove("Date");
                    result.ResponseHeaders.Remove("Connection");

                    // Parse the existing ones
                    if (result.ResponseHeaders.Server.Count != 0)
                    {
                        string headerValue = string.Join(", ", result.ResponseHeaders.Server);
                        returnInfo += "- Server: " + headerValue + Environment.NewLine;

                        // Should this even be in WinRM... ?
                        // https://www.broadcom.com/support/security-center/attacksignatures/detail?asid=34561
                        // Aiohttp versions from and including 1.0.5 and before 3.9.2
                        // Eg: curl --path-as-is host.com/data/../../../../../../../../../../../etc/passwd
                        // - Server: Python/3.9 aiohttp/3.9.1
                        if (headerValue != "Microsoft-HTTPAPI/2.0")
                        {
                            returnInfo += "-- WinRM.cs Webclient Path - Bug Reelix!!!" + Environment.NewLine;
                        }

                        result.ResponseHeaders.Remove("Server");
                    }

                    if (result.ResponseHeaders.WwwAuthenticate.Count != 0)
                    {
                        string headerValue = string.Join(", ", result.ResponseHeaders.WwwAuthenticate);
                        returnInfo += "- Authentication Methods: " + headerValue + Environment.NewLine;
                        result.ResponseHeaders.Remove("WWW-Authenticate");
                    }

                    if (result.ResponseHeaders.Any())
                    {
                        foreach (var item in result.ResponseHeaders)
                        {
                            Console.WriteLine(item.Key + " -> " + string.Join(", ", item.Value));
                        }

                        returnInfo += "- Weird WinRM Response Headers!";
                    }
                }
                // 2. /wsman failed with 404/503 -> Test MDT endpoints (with trailing slash)
                else if (result.StatusCode == HttpStatusCode.NotFound || result.StatusCode == HttpStatusCode.ServiceUnavailable)
                {
                    string[] mdtEndpoints = new[] { "MDTMonitorEvent/", "MDTMonitorData/" };
                    string? detectedEndpoint = null;

                    foreach (string endpoint in mdtEndpoints)
                    {
                        string fullUrl = $"http://{ip}:{port}/{endpoint}";
                        Web.HttpInfo check = Web.GetHttpInfo(fullUrl);

                        // Check if the endpoint reached WCF rather than getting rejected by http.sys (503)
                        bool isWcfResponse = check.StatusCode == HttpStatusCode.OK
                                             || (check.PageText != null && check.PageText.Contains("http://www.w3.org/1999/xhtml") 
                                                 && check.PageText != null && check.PageText.Contains("class=\"heading1\""));

                        if (isWcfResponse)
                        {
                            detectedEndpoint = fullUrl;
                            break;
                        }
                    }

                    if (detectedEndpoint != null)
                    {
                        portName = "MDT Monitoring";
                        returnInfo += "- Service: Microsoft Deployment Toolkit (MDT) Monitoring" + Environment.NewLine;
                        returnInfo += $"- Endpoint: {detectedEndpoint}";
                    }
                    else
                    {
                        // Check for generic WCF Service exposing WSDL
                        Web.HttpInfo wcfCheck = Web.GetHttpInfo($"http://{ip}:{port}/?wsdl");
                        if (wcfCheck.StatusCode == HttpStatusCode.OK)
                        {
                            portName = "WCF Service";
                            returnInfo += $"- Service: Generic WCF / .NET Web Service (WSDL: http://{ip}:{port}/?wsdl)";
                        }
                        else
                        {
                            portName = "HTTP.sys";
                            returnInfo += $"- Server: Microsoft-HTTPAPI/2.0 (/wsman returned {result.StatusCode}; unknown endpoint)";
                        }
                    }
                }
                else
                {
                    returnInfo += $"- Unknown response: {result.StatusCode} - Bug Reelix!";
                }
            }
            catch (Exception ex)
            {
                string exType = ex.GetType().Name;
                if (ex.Message.StartsWith("No connection could be made because the target machine actively refused it."))
                {
                    returnInfo += "- No connection could be made because the target machine actively refused it - The Port is probably Closed.";
                }
                else
                {
                    returnInfo += $"- Fatal Response in WinRM.cs of type {exType}: {ex.Message} - Bug Reelix!";
                    General.HandleUnknownException(ex);
                }
            }

            returnInfo = returnInfo.Trim(Environment.NewLine.ToCharArray());
            return (portName, returnInfo);
        }
    }
}