using System;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Reecon.Color;

namespace Reecon;

public static class ApiKey
{
    public static void Search(string[] args)
    {
        if (args.Length != 2)
        {
            Console.WriteLine("Key Scan Usage: reecon -apikey MYKEYHERE");
            return;
        }

        string apiKey = args[1];
        bool found = false;
        // https://github.com/streaak/keyhacks
        
        // Anthropic
        if (Regex.IsMatch(apiKey, @"^sk-ant-api03-[A-Za-z0-9_-]{93}AA$"))
        {
            found = true;
            Console.WriteLine("Potential Anthropic API Key - Bug Reelix to implement a test.");
            /*
             * curl https://api.anthropic.com/v1/models \
                       -H "x-api-key: sk-ant-api03-q7N_4m.....1sE6uA9zR2fAA" \
                       -H "anthropic-version: 2023-06-01"
               {"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"},"request_id":"req_011CgEzQavMkUJiNVXTcWJzL"}
             */
        }
        // Discord
        if (Regex.IsMatch(apiKey, "/[\\w-]{24}\\.[\\w-]{6}\\.[\\w-]{27,}/\r\n\r\n"))
        {
            found = true;
            Console.WriteLine("Potential Discord Key / Token");
        }
        // Github Personal Access Token (Legacy)
        if (Regex.IsMatch(apiKey, "^ghp_[a-zA-Z0-9]{36}$"))
        {
            found = true;
            Console.WriteLine("Matches Github Personal Access Token (PAT - Legacy) Format - Testing...");

            string authHeader = $"Authorization: token {apiKey}";
            var apiTestResult = Web.DownloadString("https://api.github.com/user", CustomHeader: authHeader);
            if (apiTestResult.StatusCode == HttpStatusCode.OK)
            {
                Console.WriteLine($"- The API key is {"valid".Recolor(Recolor.Green)}.");
            }
            else if (apiTestResult.StatusCode == HttpStatusCode.Unauthorized)
            {
                Console.WriteLine($"- The API key is {"invalid".Recolor(Recolor.Red)} (Bad credentials)");
            }
            else
            {
                Console.WriteLine("- Unknown API Key Response - Bug Reelix!");
            }
        }
        
        // Github Personal Access Token (Specific)
        if (Regex.IsMatch(apiKey, "^github_pat_[a-zA-Z0-9_]{82}$"))
        {
            found = true;
            Console.WriteLine("Matches Github Personal Access Token (PAT - Specific)");
            
            // Need to add something
            // Potential: curl https://api.github.com/user -H "Authorization: Bearer github_pat_......" -H "X-GitHub-Api-Version: 2022-11-28"
            Console.WriteLine("- Can't do anything with it yet, though :/");
        }
        
        // Will shift this out into its own class when this gets busier
        // Google-Maps-API-key
        if (Regex.IsMatch(apiKey, "AIza[0-9A-Za-z\\-_]{35}"))
        {
            found = true;
            Console.WriteLine("Matches Google Maps API Key Format - Testing...");

            // Sample: AIzaSyDe0LldBAVmT9ZzViJBZa0XQvR_iYEyA-0 (Don't ask)

            // Static Maps - TODO
            // Streetview - TODO
            // - https://maps.googleapis.com/maps/api/streetview?size=400x400&location=40.720032,-73.988354&fov=90&heading=235&pitch=10&key={KEY_HERE}
            // - The Google Maps Platform server rejected your request. This API project is not authorized to use this API.
            // Embed - TODO
            // Directions - TODO
            // Firebase - TODO
            /*
            curl -X POST "https://firebaseremoteconfig.googleapis.com/v1/projects/{ProjectID}/namespaces/firebase:fetch?key={Firebase Key - Same as Google Key}" \
                -H "Content-Type: application/json" \
                -d '{
                  "appId": "1:{ProjectId}:android:{App ID - 22 chars long - Unsure if always 22 chars long}",
                  "appInstanceId": "required_but_unused_value"
                }'
                {
                  "entries": {
                    "biometricsEnabled": "true",
                    "trace_list": ""
                  },
                  "state": "UPDATE",
                  "templateVersion": "22"
                }
                
                This seems to be read only - Can't write to it, although it may contain some sensitive info?
                
                */

            // Geocoding - TODO
            // Distance Matrix
            string googleDistanceMatrix =
                "https://maps.googleapis.com/maps/api/distancematrix/json?units=imperial&origins=40.6655101,-73.89188969999998&destinations=40.6905615%2C-73.9976592%7C40.6905615%2C-73.9976592%7C40.6905615%2C-73.9976592%7C40.6905615%2C-73.9976592%7C40.6905615%2C-73.9976592%7C40.6905615%2C-73.9976592%7C40.659569%2C-73.933783%7C40.729029%2C-73.851524%7C40.6860072%2C-73.6334271%7C40.598566%2C-73.7527626%7C40.659569%2C-73.933783%7C40.729029%2C-73.851524%7C40.6860072%2C-73.6334271%7C40.598566%2C-73.7527626&key=";
            var httpInfo = Web.GetHttpInfo(googleDistanceMatrix + apiKey);
            if (httpInfo.StatusCode == HttpStatusCode.OK && httpInfo.PageText != null)
            {
                if (httpInfo.PageText.Contains("The provided API key is invalid."))
                {
                    Console.WriteLine("- Google Maps - Distance Matrix - The API key is invalid.");
                }
                else if (httpInfo.PageText.Contains("You’re calling a legacy API, which is not enabled for your project."))
                {
                    Console.WriteLine("- Google Maps - Distance Matrix - Legacy API Key (Not Enabled)");
                }
                else
                {
                    Console.WriteLine($"- Google Maps - Distance Matrix - The API key is {"valid".Recolor(Recolor.Green)}.");
                }
            }

            // Find Place from Text
            string googleFindPlaceFromText =
                "https://maps.googleapis.com/maps/api/place/findplacefromtext/json?input=Museum%20of%20Contemporary%20Art%20Australia&inputtype=textquery&fields=photos,formatted_address,name,rating,opening_hours,geometry&key=";
            httpInfo = Web.GetHttpInfo(googleFindPlaceFromText + apiKey);
            if (httpInfo.StatusCode == HttpStatusCode.OK && httpInfo.PageText != null)
            {
                if (httpInfo.PageText.Contains("The provided API key is invalid."))
                {
                    Console.WriteLine("- Google Maps - Find Place from Text - The API key is invalid.");
                }
                else if (httpInfo.PageText.Contains("You’re calling a legacy API, which is not enabled for your project."))
                {
                    Console.WriteLine("- Google Maps - Find Place from Text - Legacy API Key (Not Enabled)");
                }
                else
                {
                    Console.WriteLine($"- Google Maps - Find Place from Text - The API key is {"valid".Recolor(Recolor.Green)}.");
                }
            }

            // Autocomplete
            string googleAutocomplete = "https://maps.googleapis.com/maps/api/place/autocomplete/json?input=Bingh&types=%28cities%29&key=";
            httpInfo = Web.GetHttpInfo(googleAutocomplete + apiKey);
            if (httpInfo.StatusCode == HttpStatusCode.OK && httpInfo.PageText != null)
            {
                if (httpInfo.PageText.Contains("The provided API key is invalid."))
                {
                    Console.WriteLine("- Google Maps - Autocomplete - The API key is invalid.");
                }
                else if (httpInfo.PageText.Contains("You’re calling a legacy API, which is not enabled for your project."))
                {
                    Console.WriteLine("- Google Maps - Autocomplete - Legacy API Key (Not Enabled)");
                }
                else
                {
                    Console.WriteLine($"- Google Maps - Autocomplete - The API key is {"valid".Recolor(Recolor.Green)}.");
                }
            }

            // Elevation - TODO
            // Timezone - TODO
        }

        // OpenAI
        if (Regex.IsMatch(apiKey, @"^sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,74}T3BlbkFJ[A-Za-z0-9_-]{20,74}$"))
        {
            found = true;
            Console.WriteLine("Matches an OpenAI API Key - Bug Reelix for testing.");
            // Note: The following is an invalid API Key
            // curl https://api.openai.com/v1/models -H "Authorization: Bearer sk-proj-q7Vn2Rm9Xk4Lp8Tw3Yz6.........Kl"
        }
        // SkillHub
        if (Regex.IsMatch(apiKey, "^sk-sh-[a-fA-F0-9]{32}$"))
        {
            found = true;
            Console.WriteLine("Matches SkillHub API Key Format - Bug Reelix to implement a test for this.");
            /*
             * curl https://www.skillhub.club/api/v1/anthropic/messages \
                       -H "x-api-key: sk-sh-d6c976f8b9cfbd6863bd1f4d3e61d4f2" \
                       -H "anthropic-version: 2023-06-01" \
                       -H "content-type: application/json" \
                       -d '{
                     "model": "claude-sonnet-4-5-20250929",
                     "max_tokens": 5,
                     "messages": [
                       {"role": "user", "content": "Hi"}
                     ]
                   }'
               {"error":{"type":"invalid_api_key","message":"Invalid or inactive API key","request_id":"req_mvhrys8t_ct9r4e"}}
            */
        }
        
        // Shodan
        if (Regex.IsMatch(apiKey, "^[a-zA-Z0-9]{32}$"))
        {
            found = true;
            Console.WriteLine("Matches Shodan API Key Format - Testing...");
            var apiTestResult = Web.DownloadString($"https://api.shodan.io/api-info?key={apiKey}");
            if (apiTestResult.StatusCode == HttpStatusCode.OK)
            {
                Console.WriteLine($"- The API key is {"valid".Recolor(Recolor.Green)}.");
            }
            else if (apiTestResult.StatusCode == HttpStatusCode.Unauthorized)
            {
                Console.WriteLine($"- The API key is {"invalid".Recolor(Recolor.Red)} - Unauthorized");
            }
        }
        
        // Telegram Bot Token
        // /^[0-9]{8,10}:[a-zA-Z0-9_-]{35}$/
        if (Regex.IsMatch(apiKey, "^[0-9]{8,10}:[a-zA-Z0-9_-]{35}$"))
        {
            found = true;
            Console.WriteLine("Matches Telegram Bot Token Format - Testing...");
            string telegramBotToken = $"https://api.telegram.org/bot{apiKey}/getMe";
            // /getUpdates <---
            // /getWebhookInfo
            // /getMyCommands
            var httpInfo = Web.GetHttpInfo(telegramBotToken);
            if (httpInfo.StatusCode == HttpStatusCode.OK && httpInfo.PageText != null)
            {
                Console.WriteLine($"- Telegram Bot Token - The Bot Token is {"valid".Recolor(Recolor.Green)}.");
                JsonDocument jsonData = JsonDocument.Parse(httpInfo.PageText);
                JsonElement result = jsonData.RootElement.GetProperty("result");
                if (result.TryGetProperty("username", out JsonElement jsonUsername))
                {
                    Console.WriteLine($"-- Username: {jsonUsername.GetString()}");
                }
                if (result.TryGetProperty("first_name", out JsonElement jsonFirstName))
                {
                    Console.WriteLine($"-- First Name: {jsonFirstName.GetString()}");
                }
                
                // Get Chat Info:
                // https://api.telegram.org/bot{apiKey}/getChat?chat_id=-4862820035
                
                // Get Chat Admins:
                // https://api.telegram.org/bot{apiKey}/getChatAdministrators?chat_id=-4862820035
                
                // Get Chat Member Count
                // https://api.telegram.org/bot{apiKey}/getChatMemberCount?chat_id=-4862820035
                
                // Find your own group ID
                // Forward a random message to @getidsbot - Look at Origin Chat ID
                
                // Get Bot Webhook ID
                // curl https://api.telegram.org/bot{apiKey}/getWebhookInfo
                
                // Forward message from one group to another (NOTE: Must first be an administrator in your channel!)
                // curl https://api.telegram.org/bot{apiKey}/forwardMessage -d from_chat_id=-fromGroupId -d chat_id=-toGroupId -d message_id=1
                // Note: Some ID's may be deleted - Go from 1 to ...
                
                // Create invite link (Untested)
                // curl https://api.telegram.org/bot{apiKey}/createChatInviteLink?chat_id=12345678&member_limit=1
                
                // Send message from bot to group
                // curl https://api.telegram.org/bot{apiKey}/sendMessage -d chat_id=groupIdHere -d text="Test Message"
                
            }
            else if (httpInfo.StatusCode == HttpStatusCode.Unauthorized)
            {
                Console.WriteLine("- Telegram Bot Token - The Bot Token is invalid.");
            }
        }
        
        // VirusTotal
        if (Regex.IsMatch(apiKey, "^[a-z0-9]{64}$"))
        {
            found = true;
            Console.WriteLine("Matches VirusTotal API Key Format - Testing...");
            string authHeader = $"x-apikey: {apiKey}";
            var apiTestResult = Web.DownloadString($"https://www.virustotal.com/api/v3/domains/google.com", CustomHeader: authHeader);
            if (apiTestResult.StatusCode == HttpStatusCode.OK)
            {
                Console.WriteLine($"- The API key is {"valid".Recolor(Recolor.Green)}.");
            }
            else if (apiTestResult.StatusCode == HttpStatusCode.Unauthorized)
            {
                Console.WriteLine($"- The API key is {"invalid".Recolor(Recolor.Red)} - Unauthorized");
            }
        }
                
        if (!found)
        {
            Console.WriteLine("No API keys that this program detects match this format.");
        }
    }
}