using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Reecon
{
    internal static class Osint_Steam
    {
        public static string GetInfo(string name)
        {
            // Direct profile
            string profileName = GetProfileInfo(name);
            if (profileName != "")
            {
                profileName += Environment.NewLine;
            }

            // Search
            string searchResult = GetSearchInfo(name);
            return profileName + searchResult.Trim(Environment.NewLine.ToCharArray());
        }

        private static string GetProfileInfo(string name)
        {
            string profileInfo = "";
            if (name.Contains(' '))
            {
                // Steam usernames cannot contain spaces
                return "";
            }
            
            // Formatting is fine - Try to get the profile
            string profileText = Web.DownloadString($"https://steamcommunity.com/id/{name}").Text;
            
            // The profile doesn't exist
            if (profileText.Contains("The specified profile could not be found."))
            {
                return "";
            }
            
            // It exists - Let's try get some data!
            
            // Profile Name
            if (profileText.Contains("actual_persona_name"))
            {
                string profileName = profileText.Remove(0, profileText.IndexOf("actual_persona_name", StringComparison.Ordinal) + 21);
                profileName = profileName.Substring(0, profileName.IndexOf("</span>", StringComparison.Ordinal));
                
                profileInfo = $"-- Profile: https://steamcommunity.com/id/{name} - {profileName}" + Environment.NewLine;
            }
            
            // Profile Picture
            List<string> profileLines = profileText.Split(Environment.NewLine.ToCharArray()).ToList();
            string profilePicture = profileLines.First(line => line.Contains("_full.jpg") && line.Contains("prefers-reduced-motion"));
            profilePicture = profilePicture.Remove(0, profilePicture.IndexOf("srcset=", StringComparison.Ordinal) + 8);
            profilePicture = profilePicture.Substring(0, profilePicture.IndexOf("\">", StringComparison.Ordinal));
            profileInfo += $"--- Profile Picture: {profilePicture}" + Environment.NewLine;
            
            // Real Name
            if (profileText.Contains("<bdi>") && !profileText.Contains("<bdi></bdi>"))
            {
                string realName = profileText.Remove(0, profileText.IndexOf("<bdi>", StringComparison.Ordinal) + 5);
                realName = realName.Substring(0, realName.IndexOf("</bdi>", StringComparison.Ordinal));
                profileInfo += $"--- Real Name: {realName}" + Environment.NewLine + Environment.NewLine;
            }
            else if (profileText.Contains("profile_private_info"))
            {
                profileInfo += "--- Profile marked as private";
            }

            return profileInfo;
        }

        private static string GetSearchInfo(string name)
        {
            string toReturn = "";
            // Get the session value for Steam profile searching
            string pageText = Web.DownloadString("https://steamcommunity.com/search/users/").Text;
            string sessionValue = pageText.Remove(0, pageText.IndexOf("g_sessionID = \"", StringComparison.Ordinal) + 15);
            sessionValue = sessionValue.Substring(0, sessionValue.IndexOf('"'));

            pageText = Web.DownloadString($"https://steamcommunity.com/search/SearchCommunityAjax?text={name}&filter=users&sessionid={sessionValue}", Cookie: $"sessionid={sessionValue}").Text;
            JsonDocument document = JsonDocument.Parse(pageText);
            document.RootElement.TryGetProperty("html", out JsonElement htmlElement);
            string? htmlText = null;
            if (htmlElement.ValueKind == JsonValueKind.String)
            {
                htmlText = htmlElement.GetString();
            }
            if (htmlText == null || htmlText.Contains("There are no users that match your search"))
            {
                return "";
            }
            
            htmlText = htmlText.Remove(0, htmlText.IndexOf("<a class=\"searchPersonaName\"", StringComparison.Ordinal));
            List<string> resultList = htmlText.Split("<a class=\"searchPersonaName\"", StringSplitOptions.RemoveEmptyEntries).ToList();
            foreach (string result in resultList)
            {
                // We also have their country - We can ignore that for now - Maybe later
                // 2 options - /profiles/ or /id/
                string profileLink = "";
                if (result.Substring(0, 50).Contains("https://steamcommunity.com/id/"))
                {
                    profileLink = result.Remove(0, result.IndexOf("https://steamcommunity.com/id/", StringComparison.Ordinal));
                }
                else if (result.Substring(0, 50).Contains("https://steamcommunity.com/profiles/"))
                {
                    profileLink = result.Remove(0, result.IndexOf("https://steamcommunity.com/profiles/", StringComparison.Ordinal));
                }
                else
                {
                    Console.WriteLine("Error in OSINT_Steam.GetSearchInfo - Bug Reelix!");
                    return "";
                }
                string steamLink = profileLink.Substring(0, profileLink.IndexOf('"'));
                if (steamLink == $"https://steamcommunity.com/id/{name}")
                {
                    // Match of the first - Ignore it
                    continue;
                }
                string steamName = profileLink.Remove(0, profileLink.IndexOf(">", StringComparison.Ordinal) + 1);
                steamName = steamName.Substring(0, steamName.IndexOf("<", StringComparison.Ordinal)); // Hope we don't have anyone with a > in their name
                toReturn += $"-- Possible Match: {steamName} -> {steamLink}" + Environment.NewLine;

                // This can be a bit messy - Might clean up later.
                string steamCountry = profileLink.Remove(0, profileLink.IndexOf(steamName, StringComparison.Ordinal) + steamName.Length);
                steamCountry = steamCountry.Remove(0, 10);
                steamCountry = steamCountry.Substring(0, steamCountry.IndexOf("&nbsp;", StringComparison.Ordinal));
                steamCountry = steamCountry.Trim('\n').Trim('\t');
                if (steamCountry.Contains("<br />"))
                {
                    steamCountry = steamCountry.Remove(0,  steamCountry.LastIndexOf("<br />", StringComparison.Ordinal) + 6).Trim();
                }
                if (steamCountry.Length > 0)
                {
                    toReturn += $"--- Location: {steamCountry}" + Environment.NewLine;
                }
            }
            return toReturn.Trim(Environment.NewLine.ToCharArray());
        }
    }
}
