// The files in the list and their results, as shown in the window.
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Linq;

namespace FileHasher
{
    public abstract class Observable : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;

        /// <summary>An empty name means "every property changed".</summary>
        protected void Changed(string name)
        {
            var handler = PropertyChanged;
            if (handler != null) handler(this, new PropertyChangedEventArgs(name));
        }
    }

    public sealed class HashResult : Observable
    {
        string value;
        bool matched;

        public static bool Uppercase;

        public Algorithm Algorithm { get; private set; }
        public FileItem File { get; private set; }

        /// <summary>Lowercase hex, or null until calculated.</summary>
        public string Value { get { return value; } set { this.value = value; Changed(""); } }
        public bool Ready { get { return value != null; } }
        public string Display { get { return value == null ? "Calculating..." : Uppercase ? value.ToUpperInvariant() : value; } }

        /// <summary>True when this is the hash the user is looking for.</summary>
        public bool Matched { get { return matched; } set { if (matched != value) { matched = value; Changed("Matched"); } } }

        public HashResult(Algorithm algorithm, FileItem file)
        {
            Algorithm = algorithm;
            File = file;
        }

        public void DisplayChanged() { Changed("Display"); }
    }

    /// <summary>A file in the list. Only touched by the window's thread.</summary>
    public sealed class FileItem : Observable
    {
        HashJob job;
        long modified;
        int percent; // -1 until the first progress update
        string expectedText = "";
        string expected;              // the hash found in that text, or null
        HashResult[] candidates = {}; // the results it could be, going by its length

        public string Path { get; private set; }
        public string Name { get; private set; }
        public string Folder { get; private set; }
        public string Error { get; private set; }
        public long Size { get; private set; }
        public HashResult[] Hashes { get; private set; }

        public bool Failed { get { return Error != null; } }
        public bool HasHashes { get { return Hashes.Any(h => h.Ready); } }
        public bool Done { get { return job == null && HasHashes; } }
        public bool Busy { get { return job != null && job.Started; } }
        public int Percent { get { return Math.Max(0, percent); } }

        /// <summary>Called when the user enters a different expected hash.</summary>
        public Action<FileItem> ExpectedChanged;

        /// <summary>What the hash should be, as typed or pasted, or taken from a checksum file.</summary>
        public string ExpectedText
        {
            get { return expectedText; }
            set
            {
                value = value ?? "";
                if (value == expectedText) return;
                var hash = Checksums.FindHash(value);
                SetExpected(value, hash, Hashes.Where(h => hash != null && h.Algorithm.HexLength == hash.Length).ToArray());
                if (ExpectedChanged != null) ExpectedChanged(this);
            }
        }

        public bool HasExpected { get { return expectedText.Length > 0; } }
        HashResult Match { get { return candidates.FirstOrDefault(h => h.Value == expected); } }
        public bool Verified { get { return !Failed && Match != null; } }
        /// <summary>Only once every type the hash could be has been calculated.</summary>
        public bool Mismatch { get { return !Failed && candidates.Length > 0 && Match == null && candidates.All(h => h.Ready); } }
        public string CheckText
        {
            get
            {
                return Failed || expectedText.Trim().Length == 0 ? ""
                    : candidates.Length == 0 ? "Not a complete hash"
                    : Verified ? "Matches " + Match.Algorithm.Name
                    : Mismatch ? "Does not match"
                    : "Checking...";
            }
        }
        public string MismatchText
        {
            get
            {
                return Mismatch ? "This is not the file that hash was made from: it may be damaged, changed or another version. Compared with "
                    + string.Join(", ", candidates.Select(h => h.Algorithm.Name)) + "." : null;
            }
        }

        public string State
        {
            get
            {
                return Failed ? "Failed"
                    : Busy ? Percent + "%"
                    : job != null ? "Waiting"
                    : HasHashes ? FormatSize(Size) : "No hash type selected";
            }
        }

        public FileItem(string path, Algorithm[] algorithms)
        {
            Path = path;
            Name = System.IO.Path.GetFileName(path);
            Folder = System.IO.Path.GetDirectoryName(path);
            Hashes = algorithms.Select(a => new HashResult(a, this)).ToArray();
        }

        /// <summary>Sets the expected hash when its type is known.</summary>
        public void Expect(Algorithm type, string hash)
        {
            SetExpected(hash, hash, Hashes.Where(h => h.Algorithm == type).ToArray());
        }

        void SetExpected(string text, string hash, HashResult[] possible)
        {
            expectedText = text;
            expected = hash;
            candidates = possible;
            Changed("");
        }

        /// <summary>Returns a job for the hash types still needed, or null if there is nothing to do.</summary>
        public HashJob NextJob()
        {
            if (job != null || Failed) return null;
            var wanted = Hashes.Where(h => h.Algorithm.Shown && !h.Ready).ToList();
            if (candidates.Length > 0 && Match == null)
            {
                // Several types share a length. The usual one is tried first, and the others only if that does not match.
                if (!candidates.Any(h => h.Ready || h.Algorithm.Shown)) wanted.Add(candidates[0]);
                else if (wanted.Count == 0) wanted.AddRange(candidates.Where(h => !h.Ready));
            }
            if (wanted.Count == 0) return null;
            job = new HashJob
            {
                Item = this, Path = Path, Wanted = wanted.Select(h => h.Algorithm).ToArray(), HeldSize = Size, HeldModified = modified,
                Held = Hashes.Where(h => h.Ready).Select(h => h.Algorithm).ToArray()
            };
            percent = -1;
            Changed("");
            return job;
        }

        public void Cancel()
        {
            if (job != null) job.Cancelled = true;
            job = null;
        }

        /// <summary>Forgets the results, so the file is hashed again.</summary>
        public void Reset()
        {
            Cancel();
            Clear();
            Error = null;
            Changed("");
        }

        void Clear()
        {
            foreach (var h in Hashes) h.Value = null;
        }

        public void ShowProgress()
        {
            if (!Busy || percent == job.Percent) return;
            percent = job.Percent;
            Changed("Busy");
            Changed("Percent");
            Changed("State");
        }

        /// <summary>Bytes read so far by the running job.</summary>
        public long BytesRead { get { return job == null ? 0 : System.Threading.Interlocked.Read(ref job.BytesRead); } }

        /// <summary>Takes the results, unless the job was cancelled or replaced meanwhile.</summary>
        public bool Finish(HashJob finished)
        {
            if (finished != job) return false;
            job = null;
            Size = finished.Size;
            modified = finished.Modified;
            Error = finished.Error;
            if (Failed) Clear();
            else
                foreach (var h in Hashes)
                {
                    string value;
                    if (finished.Values.TryGetValue(h.Algorithm, out value)) h.Value = value;
                }
            Changed("");
            return true;
        }

        public static string FormatSize(double bytes)
        {
            if (bytes < 1024) return bytes + (bytes == 1 ? " byte" : " bytes");
            string[] units = { "KB", "MB", "GB", "TB" };
            double value = bytes / 1024;
            int unit = 0;
            while (value >= 1024 && unit < units.Length - 1) { value /= 1024; unit++; }
            return value.ToString("0.0") + " " + units[unit];
        }
    }

    /// <summary>Adds large batches with one notification instead of one per item.</summary>
    public sealed class FileCollection : ObservableCollection<FileItem>
    {
        public void AddRange(List<FileItem> items)
        {
            if (items.Count < 100)
            {
                // Cheap enough, and unlike a reset it leaves the scroll position exactly where it was.
                foreach (var item in items) Add(item);
                return;
            }
            foreach (var item in items) Items.Add(item);
            OnPropertyChanged(new PropertyChangedEventArgs("Count"));
            OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
        }
    }
}
