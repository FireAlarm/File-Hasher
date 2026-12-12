// Reads files and runs the hash algorithms, spread over threads to suit each drive.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace FileHasher
{
    /// <summary>One request to hash one file. The worker fills it in; the window reads it back.</summary>
    public sealed class HashJob
    {
        public FileItem Item;
        public string Path;
        public Algorithm[] Wanted;

        // Hashes the window already has, and the state of the file they were made from.
        public Algorithm[] Held = new Algorithm[0];
        public long HeldSize, HeldModified;

        public volatile bool Cancelled, Started;
        public volatile int Percent;
        public long BytesRead; // progress, updated while running

        // Results. Safe to read once the job is in HashScheduler.Finished.
        public long Size, Modified;
        public Dictionary<Algorithm, string> Values;
        public string Error;
    }

    /// <summary>
    /// Hashes files one after another on its own thread, reusing its buffers. The file is read once.
    /// While this thread reads the next block, each algorithm works through earlier blocks
    /// independently on the thread pool, so a file takes as long as the slowest single stage.
    /// </summary>
    public sealed class HashWorker
    {
        const int BlockSize = 1 << 20;
        const int BlockCount = 4;

        sealed class Block
        {
            public readonly byte[] Data = new byte[BlockSize];
            public readonly CountdownEvent Pending = new CountdownEvent(0);
            public int Count;
        }

        readonly Block[] blocks = new Block[BlockCount];

        public void Run(HashJob job)
        {
            try
            {
                var info = new FileInfo(job.Path);
                job.Size = info.Length;
                job.Modified = info.LastWriteTimeUtc.Ticks;
                job.Started = true;

                // Never show hashes of two different versions of a file side by side.
                bool changed = job.Size != job.HeldSize || job.Modified != job.HeldModified;
                var algorithms = changed ? job.Held.Union(job.Wanted).ToArray() : job.Wanted;

                var values = HashFile(job, algorithms);
                if (values == null) return;
                job.Values = new Dictionary<Algorithm, string>();
                for (int i = 0; i < values.Length; i++) job.Values[algorithms[i]] = values[i];
            }
            catch (Exception ex)
            {
                job.Error = "Could not hash this file: " + ex.Message;
            }
        }

        string[] HashFile(HashJob job, Algorithm[] algorithms)
        {
            var engines = algorithms.Select(a => a.Create()).ToArray();
            try
            {
                using (var file = new FileStream(job.Path, FileMode.Open, FileAccess.Read,
                           FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan))
                {
                    // Small files: handing work to other threads costs more than it saves.
                    bool finished = job.Size <= BlockSize ? HashInline(file, engines, job) : HashPipelined(file, engines, job);
                    if (!finished) return null;
                }
                return engines.Select(e =>
                {
                    e.TransformFinalBlock(new byte[0], 0, 0);
                    return BitConverter.ToString(e.Hash).Replace("-", "").ToLowerInvariant();
                }).ToArray();
            }
            finally
            {
                foreach (var e in engines) e.Dispose();
            }
        }

        Block GetBlock(int index)
        {
            return blocks[index] ?? (blocks[index] = new Block());
        }

        bool HashInline(FileStream file, HashAlgorithm[] engines, HashJob job)
        {
            var data = GetBlock(0).Data;
            int read;
            while ((read = file.Read(data, 0, data.Length)) > 0)
            {
                if (job.Cancelled) return false;
                foreach (var e in engines) e.TransformBlock(data, 0, read, null, 0);
                Interlocked.Add(ref job.BytesRead, read);
            }
            return true;
        }

        bool HashPipelined(FileStream file, HashAlgorithm[] engines, HashJob job)
        {
            // tails[i] is the last block queued for engine i; each engine sees its blocks in order.
            var tails = new Task[engines.Length];
            for (int i = 0; i < tails.Length; i++) tails[i] = Task.FromResult(0);
            Exception failure = null;
            long done = 0;
            try
            {
                for (int n = 0; ; n = (n + 1) % BlockCount)
                {
                    var block = GetBlock(n);
                    block.Pending.Wait(); // until every engine is finished with this buffer
                    if (job.Cancelled) return false;
                    block.Count = file.Read(block.Data, 0, BlockSize);
                    if (block.Count == 0) break;

                    block.Pending.Reset(engines.Length);
                    for (int i = 0; i < engines.Length; i++)
                    {
                        var engine = engines[i];
                        tails[i] = tails[i].ContinueWith(previous =>
                        {
                            try { engine.TransformBlock(block.Data, 0, block.Count, null, 0); }
                            catch (Exception ex) { failure = ex; }
                            finally { block.Pending.Signal(); }
                        }, TaskScheduler.Default);
                    }
                    done += block.Count;
                    Interlocked.Add(ref job.BytesRead, block.Count);
                    job.Percent = (int)Math.Min(100, done * 100 / job.Size);
                }
            }
            finally
            {
                Task.WaitAll(tails); // nothing may still use the engines or buffers after this
            }
            if (failure != null) throw failure;
            return true;
        }
    }

    /// <summary>
    /// Spreads files over threads, per drive. An SSD serves many files at once; a hard disk gets one
    /// at a time, because jumping between files makes it slower.
    /// </summary>
    public sealed class HashScheduler
    {
        sealed class Drive
        {
            public readonly Queue<HashJob> Jobs = new Queue<HashJob>();
            public int Limit, Running;
        }

        readonly Dictionary<string, Drive> drives = new Dictionary<string, Drive>(StringComparer.OrdinalIgnoreCase);

        public readonly ConcurrentQueue<HashJob> Finished = new ConcurrentQueue<HashJob>();

        public void Add(HashJob job)
        {
            var root = Path.GetPathRoot(job.Path);
            lock (drives)
            {
                Drive drive;
                if (!drives.TryGetValue(root, out drive))
                {
                    // One thread is left free so the window stays responsive.
                    int many = Math.Max(1, Environment.ProcessorCount - 1);
                    drives[root] = drive = new Drive { Limit = DriveInfoNative.IsSolidState(root) ? many : 1 };
                }
                drive.Jobs.Enqueue(job);
                if (drive.Running >= drive.Limit) return;
                drive.Running++;
                new Thread(() => Work(drive)) { IsBackground = true, Name = "Hashing " + root }.Start();
            }
        }

        // Threads end when the drive has no work left, which also frees their buffers.
        void Work(Drive drive)
        {
            var worker = new HashWorker();
            while (true)
            {
                HashJob job;
                lock (drives)
                {
                    if (drive.Jobs.Count == 0) { drive.Running--; return; }
                    job = drive.Jobs.Dequeue();
                }
                if (job.Cancelled) continue;
                worker.Run(job);
                Finished.Enqueue(job);
            }
        }
    }

    static class DriveInfoNative
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool DeviceIoControl(SafeFileHandle device, uint code, int[] input, int inputSize,
            byte[] output, int outputSize, out int returned, IntPtr overlapped);

        /// <summary>True only if Windows says the drive has no seek penalty; network and unknown drives are false.</summary>
        public static bool IsSolidState(string root)
        {
            const uint QueryProperty = 0x2D1400;
            const int SeekPenaltyProperty = 7;
            if (root.Length < 2 || root[1] != ':') return false;
            using (var device = CreateFile(@"\\.\" + root.Substring(0, 2), 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (device.IsInvalid) return false;
                var result = new byte[12]; // version, size, then the seek penalty flag
                int returned;
                return DeviceIoControl(device, QueryProperty, new[] { SeekPenaltyProperty, 0, 0 }, 12,
                           result, result.Length, out returned, IntPtr.Zero)
                    && returned >= 9 && result[8] == 0;
            }
        }
    }
}
