# 🗂️ FileShield

File integrity and ransomware-behavior detection: baseline a folder, watch every change and alert on bursts that look destructive.

**Status:** in planning. Code is on the way.

## Planned features

- Baseline a chosen test folder with paths, sizes, timestamps and SHA-256 hashes
- Watch file creation, changes, deletion and renames
- Detect bursts of changes or rename patterns that may mean destructive behavior
- Alerts with a preserved event history
- Recovery only from a separate backup copy

## Built with

C#/.NET, FileSystemWatcher, SHA-256, SQLite, ASP.NET Core or Blazor

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
