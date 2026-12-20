# Smush Info (sharlot fork)

A Smash Ultimate mod that tells other programs what's happening in your match, live.

Run it on your modded Switch, and tools on your PC (stream overlays, bracket helpers, stat trackers) can see who's playing, their characters, percents, stocks, and more as the game goes on. It also saves your replays to the SD card automatically, so you never lose a set you wanted to keep.

I've tacked a whole bunch of stuff onto this for [ssbu-stream-automation](https://github.com/sticks-stuff/ssbu-stream-automation). Not my best code but it works.

## What it does

- **Live match info** - Characters, skins, percents, stocks, teams, the timer, and where each player is on screen. Your PC tools connect to the Switch and get updates as they happen.
- **1v1 stats** - In a normal 1v1 versus match (CPUs are fine), each player also gets running totals: openings, stage control, damage dealt, stocks taken, and the percents they died at. These freeze on the results screen so your overlay can show them between games.
- **Replay auto-save** - When a match ends, the replay is saved to the Vault for you and copied to your SD card, together with a file describing how the match went. No more forgetting to hit "save".

## Installation

1. Make sure your Switch is running Atmosphère and has Smash Ultimate mods working (see [What else you need](#what-else-you-need)).
2. Download `smush_info-sd.zip` from the [Releases page](https://github.com/skpeter/smush_info/releases).
3. Extract it onto the **root** of your SD card. If it asks to merge folders, say yes.
4. Start Smash. That's it.

After extracting, your SD card should have:

```
atmosphere/contents/01006A800016E000/romfs/skyline/plugins/libsmush_info.nro
ultimate/smush_info/overrides.toml
```

**Updating:** copy just the new `libsmush_info.nro` over the old one. Extracting the whole zip again resets your settings file.

## What else you need

These other mods must be installed too:

- [Arcropolis](https://github.com/Raytwo/ARCropolis/releases)
- [Smashline V2](https://github.com/HDR-Development/smashline/releases) (`libsmashline_plugin.nro`)
- [libnro_hook](https://github.com/ultimate-research/nro-hook-plugin/releases)

We recommend [Ozone](https://github.com/WuBoytH/ozone) instead of the original Skyline loader. It runs the same plugins and fixes a Skyline logging bug that can crash the game.

**Don't install these alongside it:**

- `libacmd_hook.nro` — it clashes with Smashline and crashes the game when a match loads.
- [Auto-Save Replays](https://gamebanana.com/mods/394784) — Smush Info already saves replays, and the two will fight over the save screen.

If another mod needs `libnn_hid_hook.nro`, keep it; Smush Info works fine with it.

## Where your replays go

Every saved match gets its own folder on the SD card:

```
sd:/ultimate/smush_info/replays/{replay name}/
```

Inside is a copy of the replay file and a `.json` file with the match details. The folder name is the same as the replay's name in the Vault, so you can copy the replay back into a Switch later and watch it.

The Vault itself only has room for so many replays, so the plugin keeps the newest 50 there and removes the oldest. Copies on the SD card are never deleted.

You still close the results screen yourself, like normal.

## Settings

Everything is on by default. To turn something off, open `sd:/ultimate/smush_info/overrides.toml` and remove the `#` in front of that line:

```toml
emulator_mode = "auto"

[smush_info]
disable_list = [
    # "disable_results_log",
    # "disable_replay_save",
    # "disable_stats",
]
```

| Setting | What it turns off |
| --- | --- |
| `disable_results_log` | The match details `.json` file |
| `disable_replay_save` | Replay auto-save and the SD card copy |
| `disable_stats` | The 1v1 stat totals. Percents, stocks, and positions still update. |

`emulator_mode` is only for people playing on an emulator. Leave it on `auto`; see [Emulator mode](#emulator-mode) below if you're curious.

If the settings file is missing, everything is on.

## Common questions

**How do I know it's working?**
Play a match, then look for a new folder in `sd:/ultimate/smush_info/replays/` on your SD card.

**Does it work in doubles, free-for-all, or training?**
Live info works everywhere. The 1v1 stat totals only work in a 1v1 versus match (not training, and not with Ice Climbers); other modes send zeros for those.

**Will it save a replay when I'm watching one from the Vault?**
No. Watching replays never creates new saves.

**I went to the Home menu during results. Is my replay lost?**
No, the save just pauses until you come back.

**Does it work on an emulator?**
Live matches do. Replay auto-save is turned off on emulators. See [Emulator mode](#emulator-mode).

## Credits

Original authors:
- jam1garner
- jugeeya

The 1v1 stats are a port of ReFramed's stats. If you show these numbers on a stream overlay, please credit **Vye** (Vye#0547) and **TheComet** (TheComet#5387).

Seems jam1garner has left the scene so I don't feel particularly comfortable asking them licensing questions, but consider everything I've added to this project GPLv3.

---

# Technical details

Everything below is for people building tools on top of Smush Info, or building the plugin themselves.

## Connecting

The plugin listens on port **4242** on the Switch.

- **Plain TCP:** connect and wait. Each line is one JSON object describing the current match. This is what tools like SMART use.
- **WebSocket:** a browser can connect to the same port with a normal WebSocket upgrade and gets the same JSON as text frames. This is how the live stats widget works.

Both can be connected at once. The server restarts on its own after the game is suspended or the console sleeps.

For the shape of the JSON, see [example.json](example.json), which is a finished 1v1. The live feed is that object; the results file adds `game_version` and `openings`, which are also in the sample.

`player.team` is `-1` outside team battle and `0`–`3` during team battle.

## Replay saving

When results come up, the plugin calls the game's own replay save directly (it does not press buttons on the save prompt) and copies the finished file to the SD card. Replay saving is not done while watching a Vault replay, since the end of a replay looks like a finished match.

The 1v1 results file is written as soon as the match ends, even if a match was saved less than two minutes earlier. Other modes have a two-minute cooldown between files. Sudden death does not get a second file.

## Emulator mode

`emulator_mode` is `auto`, `on`, or `off`. `auto` turns on when `sd:/atmosphere/package3` is missing, which is true on the Eden emulator and false on a real Atmosphère SD card.

While it's on:
- Live matches work as normal, and Vault playback still sends match data.
- Replay save is off.
- The ending stock count comes from deaths seen during the match instead of asking the game on the results screen. A self-destruct on the last stock can show up as the opponent taking that stock.
- Screen position does not update during Vault playback.

On Eden, closing the game leaves port 4242 open, so a tool can connect and receive nothing until the Eden process is closed.

## Building from source

You need [Rust](https://www.rust-lang.org/tools/install). Then install cargo-skyline:

```sh
cargo install cargo-skyline
```

Build the plugin from the project root (next to `Cargo.toml`):

```sh
cargo skyline build --release
```

The plugin ends up at `target/aarch64-skyline-switch/release/libsmush_info.nro`. Copy it to:

```
sd:/atmosphere/contents/01006A800016E000/romfs/skyline/plugins
```

To build the same SD card zip as the release:

```sh
bash scripts/package-sd.sh
# Windows: powershell -File scripts/package-sd.ps1
```

If your Switch runs an FTP server, cargo-skyline can install it for you and show logs:

```sh
cargo skyline set-ip [Switch IP]
cargo skyline run
```

The shared stats code lives in `smush_info_shared/`. Run its tests from inside that folder with `cargo test --lib`.

After a game update, `tools/scan_nso_offsets.py` finds the new code offsets the plugin needs.
