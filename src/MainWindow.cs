// File Hasher - hashes many files at once and lists the results.
// Written for the C# 5 compiler that ships with Windows; build with build.bat.
using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media.Imaging;
using System.Windows.Shell;
using System.Windows.Threading;
using Microsoft.Win32;

[assembly: AssemblyTitle("File Hasher")]
[assembly: AssemblyProduct("File Hasher")]
[assembly: AssemblyVersion("2.2.0.0")]
[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]

namespace FileHasher
{
    public sealed class TypeGroup
    {
        public string Name { get; set; }
        public Algorithm[] Types { get; set; }
    }

    public sealed class App
    {
        readonly Algorithm[] algorithms = Algorithm.All();
        readonly FileCollection files = new FileCollection();
        readonly Dictionary<string, FileItem> byPath = new Dictionary<string, FileItem>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<FileItem> active = new HashSet<FileItem>();
        readonly HashScheduler scheduler = new HashScheduler();
        readonly DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(33) };
        readonly Stopwatch busyTime = new Stopwatch();
        readonly Settings settings = Settings.Load();
        long finishedBytes;
        bool changingTypes;
        string notice; // a problem with the last files added, shown in place of the speed

        readonly TextBlock status, speed, findResult, findHint;
        readonly TextBox findBox;
        readonly UIElement emptyHint, dropOverlay, fileArea, settingsPanel;
        readonly Button copyAll, save, clear, findClear, settingsButton, settingsClose;
        readonly ProgressBar totalProgress;
        readonly Border findBar;

        public Window Window { get; private set; }

        T Find<T>(string name) { return (T)Window.FindName(name); }

        static object LoadXaml(string name)
        {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name)) return XamlReader.Load(stream);
        }

        /// <summary>Needs an Application to exist, to hold the theme.</summary>
        public App()
        {
            Application.Current.Resources.MergedDictionaries.Add((ResourceDictionary)LoadXaml("Theme.xaml"));
            Window = (Window)LoadXaml("MainWindow.xaml");
            using (var icon = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"))
                Window.Icon = BitmapFrame.Create(icon, BitmapCreateOptions.None, BitmapCacheOption.OnLoad);

            status = Find<TextBlock>("StatusText");
            speed = Find<TextBlock>("SpeedText");
            totalProgress = Find<ProgressBar>("TotalProgress");
            emptyHint = Find<UIElement>("EmptyHint");
            dropOverlay = Find<UIElement>("DropOverlay");
            fileArea = Find<UIElement>("FileList");
            findBar = Find<Border>("FindBar");
            findBox = Find<TextBox>("FindBox");
            findHint = Find<TextBlock>("FindHint");
            findResult = Find<TextBlock>("FindResult");
            findClear = Find<Button>("FindClear");
            copyAll = Find<Button>("CopyAllButton");
            save = Find<Button>("SaveButton");
            clear = Find<Button>("ClearButton");
            settingsPanel = Find<UIElement>("SettingsPanel");
            settingsButton = Find<Button>("SettingsButton");
            settingsClose = Find<Button>("SettingsClose");

            if (settings.Types != null)
                foreach (var a in algorithms) a.Shown = settings.Types.Contains(a.Name);
            foreach (var a in algorithms)
                a.PropertyChanged += (s, e) => { if (!changingTypes) TypesChanged(); };
            Find<ItemsControl>("GroupList").ItemsSource = algorithms.GroupBy(a => a.Group)
                .Select(g => new TypeGroup { Name = g.Key, Types = g.ToArray() }).ToArray();

            var list = (ItemsControl)fileArea;
            list.ItemsSource = files;
            list.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler(OnListButton));

            Find<Button>("AddButton").Click += (s, e) => PickFiles();
            Find<Button>("FolderButton").Click += (s, e) => PickFolder();
            Find<Button>("CheckButton").Click += (s, e) => PickChecksumFile();
            Find<Button>("CommonButton").Click += (s, e) => ShowTypes(a => a.Common);
            copyAll.Click += (s, e) => CopyAll();
            save.Click += (s, e) => Save();
            clear.Click += (s, e) => Clear();
            findBox.TextChanged += (s, e) => UpdateFind();
            findClear.Click += (s, e) => { findBox.Clear(); findBox.Focus(); };
            timer.Tick += (s, e) => Tick();

            SetUpSettings();
            SetUpDragging();
            SetUpKeys();
            Refresh();
        }

        // ---------- Settings ----------

        void SetUpSettings()
        {
            var work = SystemParameters.WorkArea;
            Window.Width = Math.Min(settings.Width, work.Width);
            Window.Height = Math.Min(settings.Height, work.Height);
            if (settings.Maximized) Window.WindowState = WindowState.Maximized;
            Window.Topmost = settings.OnTop;
            HashResult.Uppercase = settings.Uppercase;

            ((FrameworkElement)settingsPanel).DataContext = settings;
            Find<TextBlock>("AboutText").Text = "File Hasher " + Assembly.GetExecutingAssembly().GetName().Version.ToString(2)
                + ". Files are read on this PC and never sent anywhere.";
            settingsButton.Click += (s, e) => ShowSettings(true);
            settingsClose.Click += (s, e) => ShowSettings(false);
            settingsPanel.MouseLeftButtonDown += (s, e) => { if (e.OriginalSource == settingsPanel) ShowSettings(false); };

            settings.PropertyChanged += (s, e) =>
            {
                Window.Topmost = settings.OnTop;
                if (HashResult.Uppercase != settings.Uppercase)
                {
                    HashResult.Uppercase = settings.Uppercase;
                    foreach (var f in files)
                        foreach (var h in f.Hashes) h.DisplayChanged();
                }
                ThemeColors.Apply(settings.Theme, Window);
                settings.Save();
            };

            ThemeColors.Apply(settings.Theme, Window);
            Window.SourceInitialized += (s, e) => ThemeColors.Apply(settings.Theme, Window); // now there is a title bar to colour
            SystemEvents.UserPreferenceChanged += (s, e) => Window.Dispatcher.BeginInvoke(new Action(() =>
            {
                if (settings.Theme == "System" && ThemeColors.IsDark != ThemeColors.SystemIsDark()) ThemeColors.Apply("System", Window);
            }));
            Window.Closing += (s, e) =>
            {
                settings.Maximized = Window.WindowState == WindowState.Maximized;
                if (!Window.RestoreBounds.IsEmpty)
                {
                    settings.Width = Window.RestoreBounds.Width;
                    settings.Height = Window.RestoreBounds.Height;
                }
                settings.Save();
            };
        }

        void ShowSettings(bool show)
        {
            settingsPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            // Keeps Tab and shortcuts from reaching what is behind the panel.
            Find<UIElement>("Main").IsEnabled = !show;
            if (show) settingsClose.Focus(); else settingsButton.Focus();
        }

        bool SettingsOpen { get { return settingsPanel.Visibility == Visibility.Visible; } }

        /// <summary>Changes several hash types at once, so files are read once and not once per type.</summary>
        void ShowTypes(Func<Algorithm, bool> shown)
        {
            changingTypes = true;
            foreach (var a in algorithms) a.Shown = shown(a);
            changingTypes = false;
            TypesChanged();
        }

        void TypesChanged()
        {
            settings.Types = algorithms.Where(a => a.Shown).Select(a => a.Name).ToArray();
            settings.Save();
            foreach (var f in files) Schedule(f);
            Refresh();
        }

        // ---------- Adding files ----------

        void SetUpDragging()
        {
            // Preview events, so drops also work over the text boxes.
            Window.PreviewDragEnter += OnDrag;
            Window.PreviewDragOver += OnDrag;
            Window.PreviewDragLeave += (s, e) => dropOverlay.Visibility = Visibility.Collapsed;
            Window.PreviewDrop += (s, e) =>
            {
                dropOverlay.Visibility = Visibility.Collapsed;
                e.Handled = true;
                var paths = e.Data.GetData(DataFormats.FileDrop) as string[];
                if (paths != null && !SettingsOpen) AddPaths(paths);
            };
        }

        void OnDrag(object sender, DragEventArgs e)
        {
            bool ok = e.Data.GetDataPresent(DataFormats.FileDrop) && !SettingsOpen;
            e.Effects = ok ? DragDropEffects.Copy : DragDropEffects.None;
            dropOverlay.Visibility = ok ? Visibility.Visible : Visibility.Collapsed;
            e.Handled = true;
        }

        void SetUpKeys()
        {
            DataObject.AddPastingHandler(Window, OnPasting);
            Window.PreviewKeyDown += (s, e) =>
            {
                if (SettingsOpen)
                {
                    if (e.Key == Key.Escape) { ShowSettings(false); e.Handled = true; }
                    return;
                }
                bool control = Keyboard.Modifiers == ModifierKeys.Control;
                e.Handled = true;
                if (control && e.Key == Key.O) PickFiles();
                else if (control && e.Key == Key.S) { if (save.IsEnabled) Save(); }
                else if (control && e.Key == Key.F) { findBox.Focus(); findBox.SelectAll(); }
                else if (control && e.Key == Key.V && Paste()) { }
                else if (e.Key == Key.F5) HashAgain(files.ToArray());
                else if (e.Key == Key.Escape && findBox.Text.Length > 0) findBox.Clear();
                else e.Handled = false;
            };
        }

        /// <summary>A text box keeps only the first line of a paste, so the hash is picked out of longer text here.</summary>
        static void OnPasting(object sender, DataObjectPastingEventArgs e)
        {
            var text = e.SourceDataObject.GetData(DataFormats.UnicodeText) as string;
            if (text == null || text.Trim().IndexOf('\n') < 0) return;
            var box = e.OriginalSource as FrameworkElement;
            var file = box == null ? null : box.DataContext as FileItem;
            // In a list for several files, the line naming this file is the right one.
            var line = file == null ? null : text.Split('\n').FirstOrDefault(
                l => l.IndexOf(file.Name, StringComparison.OrdinalIgnoreCase) >= 0 && Checksums.FindHash(l) != null);
            var hash = Checksums.FindHash(line ?? text);
            if (hash != null) e.DataObject = new DataObject(DataFormats.UnicodeText, hash);
        }

        /// <summary>Pastes copied files into the list, or copied text into the find box unless another box is in use.</summary>
        bool Paste()
        {
            try
            {
                if (Clipboard.ContainsFileDropList())
                {
                    AddPaths(Clipboard.GetFileDropList().Cast<string>().ToArray());
                    return true;
                }
                var box = Keyboard.FocusedElement as TextBox;
                if ((box != null && !box.IsReadOnly) || !Clipboard.ContainsText()) return false;
                findBox.Text = Clipboard.GetText().Trim();
                return true;
            }
            catch (ExternalException)
            {
                return false;
            }
        }

        void PickFiles()
        {
            var dialog = new OpenFileDialog { Multiselect = true, Title = "Choose files to hash", Filter = "All files|*.*" };
            if (dialog.ShowDialog(Window) == true) Add(dialog.FileNames, false);
        }

        void PickFolder()
        {
            using (var dialog = new System.Windows.Forms.FolderBrowserDialog())
            {
                dialog.Description = "Choose a folder to hash" + (settings.Subfolders ? ", including its subfolders" : "");
                dialog.ShowNewFolderButton = false;
                if (dialog.ShowDialog() == System.Windows.Forms.DialogResult.OK) AddPaths(new[] { dialog.SelectedPath });
            }
        }

        void PickChecksumFile()
        {
            var dialog = new OpenFileDialog
            {
                Title = "Choose a checksum file",
                Filter = "Checksum files|" + string.Join(";", algorithms.Select(a => "*." + a.Extension))
                    + ";*sum;*sums;*sums.txt;*.crc32;*.sha3;*.blake2b;*.blake3;*.ripemd160|All files|*.*"
            };
            if (dialog.ShowDialog(Window) == true) CheckFile(dialog.FileName);
        }

        /// <summary>Adds files and folders. Checksum files are used to check the files they list.</summary>
        public void AddPaths(ICollection<string> paths)
        {
            Add(paths, true);
        }

        /// <summary>
        /// Looking up the paths happens in the background, since a large folder, a sleeping disk or a
        /// network drive can take seconds to answer.
        /// </summary>
        void Add(ICollection<string> paths, bool useChecksumFiles)
        {
            if (paths.Count == 0) return;
            bool subfolders = settings.Subfolders;
            Task.Run(() =>
            {
                var found = new List<FileEntry>();
                string problem = null;
                foreach (var path in paths)
                {
                    try
                    {
                        if (Directory.Exists(path)) AddFolder(path, subfolders, found);
                        else if (useChecksumFiles && Checksums.IsChecksumFile(path, algorithms))
                        {
                            var list = path;
                            Window.Dispatcher.BeginInvoke(new Action(() => CheckFile(list)));
                        }
                        else found.Add(new FileEntry { Path = Path.GetFullPath(path) });
                    }
                    catch (Exception ex)
                    {
                        problem = "Could not add " + path + ": " + ex.Message;
                    }
                }
                Window.Dispatcher.BeginInvoke(new Action(() => AddFiles(found, problem)));
            });
        }

        static void AddFolder(string folder, bool subfolders, List<FileEntry> found)
        {
            found.AddRange(Directory.GetFiles(folder).Select(f => new FileEntry { Path = f }));
            if (!subfolders) return;
            foreach (var child in Directory.GetDirectories(folder))
            {
                // Links to other folders are skipped: they can loop forever.
                if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) != 0) continue;
                try { AddFolder(child, true, found); }
                catch (UnauthorizedAccessException) { } // a system folder this user cannot open
            }
        }

        public void CheckFile(string path)
        {
            Task.Run(() =>
            {
                List<FileEntry> entries = null;
                string problem = null;
                try
                {
                    int skipped;
                    entries = Checksums.Read(path, algorithms, out skipped);
                    if (entries.Count == 0) problem = "No hashes found in " + Path.GetFileName(path);
                    else if (skipped > 0)
                        problem = skipped + (skipped == 1 ? " line in " : " lines in ") + Path.GetFileName(path) + " could not be understood";
                }
                catch (Exception ex)
                {
                    problem = "Could not read " + path + ": " + ex.Message;
                }
                Window.Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (entries != null && entries.Count > 0)
                    {
                        var needed = new HashSet<Algorithm>(entries.Select(x => x.Type));
                        if (needed.Any(a => !a.Shown)) ShowTypes(a => a.Shown || needed.Contains(a));
                        AddFiles(entries, problem);
                    }
                    else status.Text = problem;
                }));
            });
        }

        void AddFiles(List<FileEntry> entries, string problem)
        {
            var added = new List<FileItem>();
            foreach (var entry in entries)
            {
                FileItem item;
                if (byPath.TryGetValue(entry.Path, out item))
                {
                    item.Reset(); // added again: it may have changed
                }
                else
                {
                    item = new FileItem(entry.Path, algorithms) { ExpectedChanged = OnExpectedChanged };
                    byPath.Add(entry.Path, item);
                    added.Add(item);
                }
                if (entry.Hash != null) item.Expect(entry.Type, entry.Hash);
                Schedule(item);
            }
            files.AddRange(added);
            Refresh();
            notice = problem;
            if (notice != null) speed.Text = notice;
        }

        // ---------- Hashing ----------

        void Schedule(FileItem item)
        {
            var job = item.NextJob();
            if (job == null) return;
            if (active.Count == 0)
            {
                finishedBytes = 0;
                busyTime.Restart();
                speed.Text = "";
                notice = null;
            }
            active.Add(item);
            scheduler.Add(job);
            timer.Start();
        }

        /// <summary>Waits for a pause in the typing, since half a hash can look like a shorter type.</summary>
        async void OnExpectedChanged(FileItem item)
        {
            Refresh();
            var text = item.ExpectedText;
            await Task.Delay(400);
            FileItem current;
            if (item.ExpectedText != text || !byPath.TryGetValue(item.Path, out current) || current != item) return;
            Schedule(item);
        }

        void HashAgain(ICollection<FileItem> items)
        {
            foreach (var item in items)
            {
                item.Reset();
                Schedule(item);
            }
            Refresh();
        }

        /// <summary>Collects results and progress in batches, so thousands of small files cannot flood the window.</summary>
        void Tick()
        {
            HashJob job;
            bool any = false;
            while (scheduler.Finished.TryDequeue(out job))
            {
                if (!job.Item.Finish(job)) continue;
                any = true;
                finishedBytes += job.BytesRead;
                active.Remove(job.Item);
                // Counted as busy until here, so a type switched on meanwhile does not restart the clock.
                var next = job.Item.NextJob();
                if (next != null) { active.Add(job.Item); scheduler.Add(next); }
            }
            foreach (var item in active) item.ShowProgress();
            if (any) Refresh();
            ShowSpeed();
        }

        void ShowSpeed()
        {
            bool busy = active.Count > 0;
            if (!busy) { timer.Stop(); busyTime.Stop(); }
            long bytes = finishedBytes + active.Sum(f => f.BytesRead);
            double seconds = busyTime.Elapsed.TotalSeconds;
            if (notice != null) speed.Text = notice;
            else if (busy && seconds > 0.5) speed.Text = FileItem.FormatSize(Math.Round(bytes / seconds)) + "/s";
            else if (!busy && bytes > 0)
                speed.Text = FileItem.FormatSize(bytes) + " in " + (seconds < 60 ? seconds.ToString("0.0") + " s" : busyTime.Elapsed.ToString(@"h\:mm\:ss"));

            double part = files.Count == 0 ? 0 : (files.Count - active.Count + active.Sum(f => f.Percent) / 100.0) / files.Count;
            totalProgress.Value = part;
            totalProgress.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
            Window.TaskbarItemInfo.ProgressState = busy ? TaskbarItemProgressState.Normal : TaskbarItemProgressState.None;
            Window.TaskbarItemInfo.ProgressValue = part;
        }

        void Clear()
        {
            foreach (var f in active) f.Cancel();
            active.Clear();
            byPath.Clear();
            files.Clear();
            notice = null;
            ShowSpeed();
            speed.Text = "";
            Refresh();
        }

        void Refresh()
        {
            int done = files.Count(f => f.Done), failed = files.Count(f => f.Failed);
            int good = files.Count(f => f.Verified), bad = files.Count(f => f.Mismatch);
            emptyHint.Visibility = files.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            fileArea.Visibility = files.Count == 0 ? Visibility.Collapsed : Visibility.Visible;
            copyAll.IsEnabled = save.IsEnabled = done > 0;
            clear.IsEnabled = files.Count > 0;

            var text = new StringBuilder();
            if (files.Count == 0) text.Append("No files yet");
            else text.Append(done + " of " + files.Count + (files.Count == 1 ? " file" : " files") + " hashed");
            if (good > 0) text.Append(", " + good + " verified");
            if (bad > 0) text.Append(", " + bad + (bad == 1 ? " does not match" : " do not match"));
            if (failed > 0) text.Append(", " + failed + " failed");
            status.Text = text.ToString();
            UpdateFind();
        }

        // ---------- Finding a hash ----------

        void UpdateFind()
        {
            var typed = findBox.Text.Trim();
            findHint.Visibility = findBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
            findClear.Visibility = findBox.Text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
            var wanted = Checksums.FindHash(typed);
            var found = new List<HashResult>();
            foreach (var f in files)
                foreach (var h in f.Hashes)
                {
                    h.Matched = wanted != null && h.Value == wanted && h.Algorithm.Shown;
                    if (h.Matched) found.Add(h);
                }

            string text = "", color = "Muted";
            if (found.Count > 0)
            {
                text = found.Count == 1 ? "Matches " + found[0].File.Name + " (" + found[0].Algorithm.Name + ")" : "Matches " + found.Count + " files";
                color = "Good";
            }
            else if (typed.Length > 0)
            {
                var possible = wanted == null ? new Algorithm[0] : algorithms.Where(a => a.HexLength == wanted.Length).ToArray();
                if (possible.Length == 0) text = "Not a complete hash";
                else if (files.Count == 0) text = "Add files to compare";
                else if (active.Count > 0) text = "Checking...";
                else
                {
                    var hidden = possible.Where(a => !a.Shown).Select(a => a.Name).ToArray();
                    text = "No match" + (hidden.Length > 0 ? ". Not checked: " + string.Join(", ", hidden) : "");
                    color = "Bad";
                }
            }
            findResult.Text = text;
            findResult.ToolTip = text.Length > 0 ? text : null;
            findResult.SetResourceReference(TextBlock.ForegroundProperty, color);
            findBar.SetResourceReference(Border.BorderBrushProperty, color == "Muted" ? "ControlLine" : color);
        }

        // ---------- Using the results ----------

        void OnListButton(object sender, RoutedEventArgs e)
        {
            var button = e.OriginalSource as Button;
            if (button == null) return;
            var hash = button.DataContext as HashResult;
            var file = button.DataContext as FileItem;
            switch (button.CommandParameter as string)
            {
                case "copy":
                    Copy(hash.Display, "Copied " + hash.Algorithm.Name + " of " + hash.File.Name);
                    break;
                case "clearExpected":
                    file.ExpectedText = "";
                    break;
                case "again":
                    HashAgain(new[] { file });
                    break;
                case "folder":
                    if (File.Exists(file.Path)) Process.Start("explorer.exe", "/select,\"" + file.Path + "\"");
                    else status.Text = file.Name + " is no longer there";
                    break;
                case "remove":
                    file.Cancel();
                    active.Remove(file);
                    byPath.Remove(file.Path);
                    files.Remove(file);
                    Refresh();
                    ShowSpeed();
                    break;
            }
        }

        void CopyAll()
        {
            int count = files.Count(f => f.Done);
            Copy(Checksums.Text(files), "Copied hashes of " + count + (count == 1 ? " file" : " files"));
        }

        void Copy(string text, string message)
        {
            try
            {
                Clipboard.SetDataObject(text, true);
                status.Text = message;
            }
            catch (ExternalException)
            {
                status.Text = "Another program is using the clipboard. Try again.";
            }
        }

        void Save()
        {
            var shown = algorithms.Where(a => a.Shown).ToArray();
            var filters = new[] { "Text file|*.txt", "CSV for spreadsheets|*.csv", "JSON|*.json" }
                .Concat(shown.Select(a => a.Name + " checksum file|*." + a.Extension));
            var dialog = new SaveFileDialog
            {
                Title = "Save hashes", FileName = "hashes", Filter = string.Join("|", filters),
                InitialDirectory = files[0].Folder
            };
            if (dialog.ShowDialog(Window) != true) return;
            SaveTo(dialog.FileName, dialog.FilterIndex > 3 ? shown[dialog.FilterIndex - 4] : null);
        }

        /// <param name="type">For a checksum file; otherwise the extension decides the format.</param>
        public void SaveTo(string path, Algorithm type)
        {
            try
            {
                var extension = Path.GetExtension(path).ToLowerInvariant();
                var done = files.Where(f => f.Done).ToArray();
                var text = type != null ? Checksums.List(done, type, Path.GetDirectoryName(path))
                    : extension == ".csv" ? Checksums.Csv(done, algorithms)
                    : extension == ".json" ? Checksums.Json(done)
                    : Checksums.Text(done);
                // Excel needs the marker to read accented names; checksum tools and JSON readers reject it.
                File.WriteAllText(path, text, new UTF8Encoding(extension == ".csv"));
                status.Text = "Saved " + Path.GetFileName(path);
            }
            catch (Exception ex)
            {
                status.Text = "Could not save: " + ex.Message;
            }
        }

        [STAThread]
        static void Main(string[] args)
        {
            var application = new Application();
            var app = new App();
            app.AddPaths(args); // files dropped onto the .exe icon, or chosen through Send to
            application.Run(app.Window);
        }
    }
}
