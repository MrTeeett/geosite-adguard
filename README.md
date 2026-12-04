# GeoSite → AdGuard Home

This project generates DNS blocklists for ads and trackers in AdGuard Home. Its ad rules include the `category-ads-all` category from [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat), combined with other DNS blocklists.

The generator is written in Python 3 and uses only the standard library. GitHub Actions builds the lists daily at 04:37 UTC and publishes them as GitHub release assets. It can also be run manually.

## Available lists

| List | Contents |
| --- | --- |
| [geosite-ads.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/geosite-ads.txt) | The `category-ads-all` category from GeoSite. |
| [trackers.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/trackers.txt) | Tracker lists from ShadowWhisperer, HaGeZi Native, Frogeye, and Zach Lagden. |
| [lite.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/lite.txt) | GeoSite and HaGeZi Light. |
| [medium.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/medium.txt) | Lite and HaGeZi Normal. |
| [high.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/high.txt) | Medium and HaGeZi Pro. |
| [full.txt](https://github.com/MrTeeett/geosite-adguard/releases/latest/download/full.txt) | High, HaGeZi Ultimate, the tracker list, OISD Big, 1Hosts Xtra, and bad-hosts. |

Each level covers the previous one. Choose a single level for AdGuard Home; `geosite-ads.txt` and `trackers.txt` are also available as standalone lists. Every level includes the full GeoSite ad category, so even Lite may block some sites.

The archived Block List Project list is no longer used. Some domains from earlier builds may no longer be blocked, even though the combined list is larger.

Duplicate domains are removed during generation. A subdomain rule is also removed when a parent-domain rule already blocks it and its subdomains. Entries from hosts-format sources retain their original exact-domain matching. The levels are alternative lists, so domains may appear in more than one file. Other subscriptions enabled in AdGuard Home may overlap with these lists.

Full includes aggressive device tracker lists as well as OISD Big, 1Hosts Xtra, and bad-hosts, which cover ads, trackers, and malicious domains. It can affect websites, apps, and links, and requires more memory. If needed, add an exception in AdGuard Home's custom filtering rules or choose a less restrictive level.

## Add a list to AdGuard Home

1. Open AdGuard Home and go to **Filters → DNS blocklists**.
2. Select **Add blocklist → Add a custom list**.
3. Enter a name, such as `GeoSite Full`.
4. Paste the URL of one list into **URL or file path**. To use the full list, enter:

   ```text
   https://github.com/MrTeeett/geosite-adguard/releases/latest/download/full.txt
   ```

5. Select **Add**. For another level or a standalone list, copy its link from the table above.

The `releases/latest/download` URL remains the same as new releases are published. AdGuard Home checks for updates according to its filter update interval. These URLs become available after the first successful GitHub Actions run publishes a release. If a build or upload fails, the previously published release remains available.

## Local updates

Run the following command from this directory:

```bash
python3 -B update.py
```

The generator downloads the current sources and updates the files in `filters/`. This directory is excluded from Git; generated lists are available locally and as release assets. Invalid DNS names in bad-hosts are skipped and reported in the log. If a download fails or a source uses an unsupported format, the previous files are preserved. Downloads run in a single process.

To run the tests on Linux with systemd and cgroup v2 under a verified 2 GiB memory limit:

```bash
systemd-run --user --scope -p MemoryMax=2G -p MemorySwapMax=0 -p TasksMax=64 -- python3 -B -c 'import os, pathlib, sys; group = pathlib.Path("/proc/self/cgroup").read_text().strip().split("::", 1)[1]; limit = pathlib.Path("/sys/fs/cgroup" + group, "memory.max").read_text().strip(); limit == "2147483648" or sys.exit("Memory limit is not active"); os.execvp("python3", ["python3", "-B", "-m", "unittest", "-v"])'
```

The generator downloads the latest public `geosite.dat` from GitHub. Its SHA-256 hash appears in the header of the GeoSite ad list and each level. You can compare it with `sha256sum /usr/local/x-ui/bin/geosite.dat` on the server. If x-ui's file was updated at a different time, its contents may temporarily differ. The generator does not modify x-ui's file or AdGuard Home settings.

## Sources and licenses

- [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) — `geosite.dat`, GPL-3.0.
- [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) — Multi Light, Normal, Pro, Ultimate, and Native Tracker, GPL-3.0.
- [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists) — Tracking, Unlicense; the generator uses the [AdGuard Hostlists Registry version](https://adguardteam.github.io/HostlistsRegistry/assets/filter_69.txt).
- [Frogeye](https://hostfiles.frogeye.fr/) — First-party trackers, MIT.
- [Zach Lagden/Pi-hole-Optimized-Blocklists](https://github.com/zachlagden/Pi-hole-Optimized-Blocklists) — Tracking. The project uses MIT; its tracker list combines HaGeZi (GPL-3.0), Frogeye and [Perflyst](https://github.com/Perflyst/PiHoleBlocklist) (MIT), and the project's own entries. The original source licenses continue to apply.
- [OISD Big](https://oisd.nl/) — ads, trackers, and malicious domains, GPL-3.0.
- [1Hosts Xtra](https://github.com/badmojr/1Hosts) — an extended list, MPL-2.0; see its [credits and sources](https://badmojr.github.io/1Hosts/-data/lists/assets.txt). When last checked, the latest Xtra version was dated September 3, 2026. Each daily run uses the latest version available from its author.
- [cenk/bad-hosts](https://github.com/cenk/bad-hosts) — ads, trackers, and malicious domains, MIT. The project does not list the upstream datasets used to build its list.

The GPL-3.0 text is in `LICENSE`; other license texts and attribution are in `licenses/`. MIT notices are also included directly in the lists containing the corresponding rules. These lists filter DNS requests and cover the domains represented by their sources.
