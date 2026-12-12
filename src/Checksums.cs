// Reading checksum files (.sha256, SHA256SUMS, .sfv and so on) and saving results.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace FileHasher
{
    /// <summary>A file to add, with the hash it should have if a checksum file gave one.</summary>
    public sealed class FileEntry
    {
        public string Path;
        public Algorithm Type;
        public string Hash;
    }

    public static class Checksums
    {
        static readonly Regex Tagged = new Regex(@"^(\S+?) ?\((.+)\) ?= ([0-9a-fA-F]+)$");     // SHA256 (name) = hash
        static readonly Regex HashFirst = new Regex(@"^\\?([0-9a-fA-F]{8,128})(?:\s+\*?|\s*\*)(.+)$"); // hash *name
        static readonly Regex HashLast = new Regex(@"^(.+?)\s+([0-9a-fA-F]{8})$");               // name hash (.sfv)
        static readonly Regex HashOnly = new Regex(@"^[0-9a-fA-F]{8,128}$");

        static readonly Regex Inside = new Regex(@"(?<![0-9a-zA-Z])(?:0x)?([0-9a-fA-F]{8,128})(?![0-9a-zA-Z])");
        static readonly Regex Separated = new Regex(@"^[0-9a-fA-F]{2}(?:[\s:-]?[0-9a-fA-F]{2}){3,63}$"); // AB:CD:EF or AB CD EF

        /// <summary>
        /// Picks the hash out of pasted text, such as "SHA256: abc...  setup.exe". Returns lowercase hex, or null.
        /// </summary>
        public static string FindHash(string text)
        {
            text = text.Trim();
            if (Separated.IsMatch(text)) return Regex.Replace(text, @"[\s:-]", "").ToLowerInvariant();
            var match = Inside.Matches(text).Cast<Match>().OrderByDescending(m => m.Groups[1].Length).FirstOrDefault();
            return match == null ? null : match.Groups[1].Value.ToLowerInvariant();
        }

        /// <summary>Extensions other tools use, besides our own.</summary>
        static readonly Dictionary<string, string> Aliases = new Dictionary<string, string>
        {
            { "crc32", "CRC32" }, { "ripemd160", "RIPEMD-160" }, { "sha3", "SHA3-256" }, { "blake2b", "BLAKE2b-512" },
            { "blake3", "BLAKE3" }, { "md5sum", "MD5" }, { "sha1sum", "SHA-1" }, { "sha224sum", "SHA-224" }, { "sha256sum", "SHA-256" }, { "sha384sum", "SHA-384" }, { "sha512sum", "SHA-512" }
        };

        static readonly string[] ByLength = { "CRC32", "XXH64", "MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-384", "SHA-512" };

        static string Simple(string name) { return name.Replace("-", "").Replace("_", "").Replace("/", "").ToLowerInvariant(); }

        static Algorithm FromExtension(string path, Algorithm[] types)
        {
            var extension = Path.GetExtension(path).TrimStart('.').ToLowerInvariant();
            string name;
            Aliases.TryGetValue(extension, out name);
            return types.FirstOrDefault(t => t.Extension == extension || t.Name == name);
        }

        /// <summary>SHA256SUMS, md5sums.txt and similar.</summary>
        static Algorithm FromListName(string path, Algorithm[] types)
        {
            var name = Simple(Path.GetFileName(path));
            if (name.Contains("b2sums")) return types.First(t => t.Name == "BLAKE2b-512");
            if (name.Contains("b3sums")) return types.First(t => t.Name == "BLAKE3");
            return types.FirstOrDefault(t => name.Contains(Simple(t.Name) + "sum"));
        }

        public static bool IsChecksumFile(string path, Algorithm[] types)
        {
            return (FromExtension(path, types) ?? FromListName(path, types)) != null;
        }

        /// <summary>Reads a checksum file. skipped counts lines that could not be understood.</summary>
        public static List<FileEntry> Read(string path, Algorithm[] types, out int skipped)
        {
            if (new FileInfo(path).Length > 64 << 20) throw new InvalidDataException("It is too large to be a checksum file.");
            var entries = new List<FileEntry>();
            var folder = Path.GetDirectoryName(Path.GetFullPath(path));
            var fileType = FromExtension(path, types) ?? FromListName(path, types);
            bool sfv = fileType != null && fileType.Name == "CRC32";
            skipped = 0;
            foreach (var raw in File.ReadAllLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == ';' || line[0] == '#') continue;

                string name = null, hash = null;
                var type = fileType;
                Match m;
                if ((m = Tagged.Match(line)).Success)
                {
                    var tag = Simple(Regex.Replace(m.Groups[1].Value, "^SHA2-", "SHA")); // OpenSSL writes SHA2-256
                    if (tag == "blake2b") tag = "blake2b512";
                    type = types.FirstOrDefault(t => Simple(t.Name) == tag);
                    name = m.Groups[2].Value;
                    hash = m.Groups[3].Value;
                    if (type == null) name = null;
                }
                else if (sfv && (m = HashLast.Match(line)).Success)
                {
                    name = m.Groups[1].Value;
                    hash = m.Groups[2].Value;
                }
                else if (HashOnly.IsMatch(line))
                {
                    // "setup.exe.sha256" holding nothing but the hash of setup.exe
                    name = Path.GetFileNameWithoutExtension(path);
                    hash = line;
                }
                else if ((m = HashFirst.Match(line)).Success)
                {
                    hash = m.Groups[1].Value;
                    name = m.Groups[2].Value;
                }

                if (name != null && type == null)
                    type = types.FirstOrDefault(t => t.HexLength == hash.Length && ByLength.Contains(t.Name));
                var full = name == null || type == null || hash.Length != type.HexLength ? null : Resolve(folder, name);
                if (full == null) skipped++;
                else entries.Add(new FileEntry { Path = full, Type = type, Hash = hash.ToLowerInvariant() });
            }
            return entries;
        }

        static string Resolve(string folder, string name)
        {
            name = name.Replace('/', '\\');
            // A downloaded list must not make this PC sign in to somebody's server.
            if (name.StartsWith(@"\\")) return null;
            try { return Path.GetFullPath(Path.Combine(folder, name)); }
            catch (Exception) { return null; } // characters Windows does not allow
        }

        // ---------- Saving ----------

        static IEnumerable<HashResult> Visible(FileItem file)
        {
            return file.Hashes.Where(h => h.Algorithm.Shown && h.Ready);
        }

        static string Show(HashResult h) { return h.Display; }

        public static string Text(IEnumerable<FileItem> files)
        {
            var text = new StringBuilder();
            foreach (var file in files.Where(f => Visible(f).Any()))
            {
                text.AppendLine(file.Name);
                foreach (var h in Visible(file)) text.AppendLine("  " + h.Algorithm.Name.PadRight(12) + Show(h));
                text.AppendLine();
            }
            return text.ToString();
        }

        public static string Csv(IEnumerable<FileItem> files, Algorithm[] types)
        {
            var shown = types.Where(t => t.Shown).ToArray();
            Func<string, string> quote = s => "\"" + s.Replace("\"", "\"\"") + "\"";
            var text = new StringBuilder();
            text.AppendLine(string.Join(",", new[] { "Name", "Folder", "Size" }.Concat(shown.Select(t => t.Name))));
            foreach (var file in files.Where(f => Visible(f).Any()))
                text.AppendLine(string.Join(",", new[] { quote(file.Name), quote(file.Folder), file.Size.ToString() }
                    .Concat(shown.Select(t => file.Hashes.Where(h => h.Algorithm == t && h.Ready).Select(Show).FirstOrDefault() ?? ""))));
            return text.ToString();
        }

        public static string Json(IEnumerable<FileItem> files)
        {
            // Windows file names cannot contain control characters or quotes, so this covers everything.
            Func<string, string> quote = s => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
            return "[\r\n" + string.Join(",\r\n", files.Where(f => Visible(f).Any()).Select(file =>
                "  {\r\n    \"path\": " + quote(file.Path) + ",\r\n    \"size\": " + file.Size + ",\r\n    \"hashes\": {\r\n"
                + string.Join(",\r\n", Visible(file).Select(h => "      " + quote(h.Algorithm.Name) + ": " + quote(Show(h))))
                + "\r\n    }\r\n  }")) + "\r\n]\r\n";
        }

        /// <summary>A list other tools can check, such as sha256sum. Files below the target folder get relative names.</summary>
        public static string List(IEnumerable<FileItem> files, Algorithm type, string folder)
        {
            var prefix = folder.TrimEnd('\\') + "\\";
            var text = new StringBuilder();
            foreach (var file in files)
            {
                var hash = file.Hashes.First(h => h.Algorithm == type);
                if (!hash.Ready) continue;
                var name = file.Path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                    ? file.Path.Substring(prefix.Length) : file.Path;
                if (type.Extension == "sfv") text.Append(name + " " + hash.Value + "\r\n");
                else text.Append(hash.Value + " *" + name.Replace('\\', '/') + "\n");
            }
            return text.ToString();
        }
    }
}
