// Remembered settings, light and dark colours, and the "Send to" menu entry.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using Microsoft.Win32;

namespace FileHasher
{
    public sealed class Settings : Observable
    {
        /// <summary>Where settings are kept. Plain "name=value" lines.</summary>
        public static string FilePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "File Hasher", "settings.ini");

        string theme = "System";
        bool uppercase, subfolders, onTop;

        public double Width = 1040, Height = 760;
        public bool Maximized;
        public string[] Types; // null until the user has chosen

        public string Theme { get { return theme; } set { if (theme != value) { theme = value; Changed(""); } } }
        public bool Uppercase { get { return uppercase; } set { uppercase = value; Changed("Uppercase"); } }
        public bool Subfolders { get { return subfolders; } set { subfolders = value; Changed("Subfolders"); } }
        public bool OnTop { get { return onTop; } set { onTop = value; Changed("OnTop"); } }

        // One per theme button in the settings panel.
        public bool ThemeSystem { get { return theme == "System"; } set { if (value) Theme = "System"; } }
        public bool ThemeLight { get { return theme == "Light"; } set { if (value) Theme = "Light"; } }
        public bool ThemeDark { get { return theme == "Dark"; } set { if (value) Theme = "Dark"; } }

        /// <summary>Not stored: the shortcut itself is the setting.</summary>
        public bool SendTo
        {
            get { return SendToMenu.Installed; }
            set
            {
                try { SendToMenu.Installed = value; }
                catch (Exception ex) { MessageBox.Show("Could not change the Send to menu: " + ex.Message, "File Hasher"); }
                Changed("SendTo");
            }
        }

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                foreach (var line in File.ReadAllLines(FilePath))
                {
                    int at = line.IndexOf('=');
                    if (at < 0) continue;
                    var value = line.Substring(at + 1);
                    double number;
                    double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out number);
                    switch (line.Substring(0, at))
                    {
                        case "theme": if (value == "Light" || value == "Dark") s.theme = value; break;
                        case "uppercase": s.uppercase = value == "True"; break;
                        case "subfolders": s.subfolders = value == "True"; break;
                        case "ontop": s.onTop = value == "True"; break;
                        case "maximized": s.Maximized = value == "True"; break;
                        case "width": if (number >= 300 && number < 20000) s.Width = number; break;
                        case "height": if (number >= 300 && number < 20000) s.Height = number; break;
                        case "types": s.Types = value.Split(','); break;
                    }
                }
            }
            catch (IOException) { }                 // first start
            catch (UnauthorizedAccessException) { }
            return s;
        }

        public void Save()
        {
            var lines = new List<string>
            {
                "theme=" + theme, "uppercase=" + uppercase, "subfolders=" + subfolders, "ontop=" + onTop, "maximized=" + Maximized,
                "width=" + Width.ToString(CultureInfo.InvariantCulture), "height=" + Height.ToString(CultureInfo.InvariantCulture)
            };
            if (Types != null) lines.Add("types=" + string.Join(",", Types));
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(FilePath));
                File.WriteAllLines(FilePath, lines);
            }
            catch (IOException) { }                 // losing a preference is not worth an error message
            catch (UnauthorizedAccessException) { }
        }
    }

    public static class ThemeColors
    {
        // name, light, dark
        static readonly string[,] Colors =
        {
            { "Back", "#F3F5F8", "#15171C" },
            { "Surface", "#FFFFFF", "#1D2026" },
            { "Side", "#FAFBFC", "#191B21" },
            { "Line", "#DDE2EA", "#2E333D" },
            { "Control", "#FFFFFF", "#262A32" },
            { "ControlLine", "#C6CDD8", "#3D4450" },
            { "Hover", "#EDF1F6", "#2F343E" },
            { "Text", "#1A2030", "#E7EAF0" },
            { "Muted", "#5A6476", "#9BA5B5" },
            { "Accent", "#2457C5", "#6C9BF5" },
            { "AccentHover", "#1C489F", "#86ADF8" },
            { "AccentText", "#FFFFFF", "#0F1420" },
            { "AccentSoft", "#E8EFFC", "#232E45" },
            { "Good", "#17703F", "#63D297" },
            { "GoodSoft", "#E2F4E9", "#193325" },
            { "Bad", "#B3261E", "#F48B82" },
            { "BadSoft", "#FCEBE9", "#3C2120" },
            { "Thumb", "#BEC6D2", "#474E5B" },
            { "Scrim", "#66101520", "#99000000" }
        };

        public static bool IsDark { get; private set; }

        public static bool SystemIsDark()
        {
            const string key = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";
            return Registry.GetValue(key, "AppsUseLightTheme", 1) as int? == 0;
        }

        public static void Apply(string theme, Window window)
        {
            IsDark = theme == "Dark" || (theme == "System" && SystemIsDark());
            for (int i = 0; i < Colors.GetLength(0); i++)
            {
                var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(Colors[i, IsDark ? 2 : 1]));
                brush.Freeze();
                Application.Current.Resources[Colors[i, 0]] = brush;
            }
            var handle = new WindowInteropHelper(window).Handle;
            int dark = IsDark ? 1 : 0;
            const int useDarkTitleBar = 20;
            if (handle != IntPtr.Zero) DwmSetWindowAttribute(handle, useDarkTitleBar, ref dark, 4);
        }

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr window, int attribute, ref int value, int size);
    }

    /// <summary>A shortcut in the user's "Send to" folder, so files can be hashed from Explorer's right-click menu.</summary>
    public static class SendToMenu
    {
        static string ShortcutPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.SendTo), "File Hasher.lnk"); }
        }

        public static bool Installed
        {
            get { return File.Exists(ShortcutPath); }
            set
            {
                if (!value) { File.Delete(ShortcutPath); return; }
                var type = Type.GetTypeFromProgID("WScript.Shell");
                var shell = Activator.CreateInstance(type);
                var shortcut = type.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { ShortcutPath });
                shortcut.GetType().InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut,
                    new object[] { Assembly.GetExecutingAssembly().Location });
                shortcut.GetType().InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
            }
        }
    }
}
