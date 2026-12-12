# File Hasher

A fast, free Windows app for hashing many files at once and checking them against the hashes you expect.

## Download

Get `FileHasher-2.2-windows.zip` from the [Releases](../../releases) page, unzip it and run `FileHasher.exe`. You don't need to install anything.

Windows may show a SmartScreen warning the first time, because the app isn't signed. Click **More info**, then **Run anyway**.

## Features

- **Hash many files at once.** Drop in files or whole folders, and each file's hashes appear as soon as it is done.
- **21 hash types:** CRC32, Adler-32, XXH64, MD5, SHA-1, RIPEMD-160, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (256-bit), SHAKE256 (512-bit), BLAKE2b-256, BLAKE2b-512 and BLAKE3.
- **Check a file:** paste the expected hash under the file to see whether it matches. You don't need to say which type it is.
- **Find a hash:** paste a hash from a download page and the file it belongs to is highlighted.
- **Checksum files:** opens `.sha256`, `.md5`, `SHA256SUMS`, `.sfv`, BSD-style and OpenSSL-style lists, and checks every file they name.
- **Save results** as text, CSV, JSON or a checksum file that `sha256sum`, `md5sum` and `b2sum` can read.
- **Fast:** each file is read only once for all the types you choose. The types run in parallel, and several files are hashed at once on SSDs but one at a time on hard disks.
- Light and dark themes, an optional "Send to" menu entry, and keyboard shortcuts.
- Works offline. Files are read on your PC and never sent anywhere.

## Requirements

Windows 10 or 11, 64-bit. The .NET Framework 4.8 it needs is built into Windows, so there is nothing else to install.

## Building

No Visual Studio or SDK is needed. Run this in the project folder:

```
build.bat
```

It uses the C# compiler that ships with Windows (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) and produces `FileHasher.exe`. Close the app before rebuilding, or give another output name: `build.bat Test.exe`.

## Keyboard shortcuts

| Keys | Action |
|---|---|
| Ctrl+O | Add files |
| Ctrl+S | Save results |
| Ctrl+F | Find a hash |
| Ctrl+V | Paste files, or a hash to find |
| F5 | Hash every file again |
| Esc | Clear the search, or close Settings |

## Source layout

| File | Contents |
|---|---|
| `src/MainWindow.cs` | The window, and the program's entry point |
| `src/MainWindow.xaml`, `src/Theme.xaml` | Layout and control styles |
| `src/Engine.cs` | Reading files and running the hashes in parallel |
| `src/Algorithms.cs` | The list of hash types and the algorithms Windows lacks |
| `src/Sha2.cs` | SHA-224, SHA-512/224 and SHA-512/256 |
| `src/Checksums.cs` | Reading and writing checksum files |
| `src/Files.cs` | The file list and each file's results |
| `src/Settings.cs` | Settings, themes and the "Send to" entry |

Settings are stored in `%APPDATA%\File Hasher\settings.ini`.

## License

MIT. See [LICENSE](LICENSE).
