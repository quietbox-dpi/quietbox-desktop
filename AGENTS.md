# Commands

- Build: `cargo build` (the whole workspace: the app starts `quietboxd` from its own folder, so building only `ui-slint` breaks Setup)
- Run: `cargo build && target/debug/quietbox`
- Test: `cargo test`, or one crate: `cargo test -p ui-slint`
- After `quietbox-core` was pushed: `cargo update core-engine blockcheck dns-resolver`
- After `quietbox-common` was pushed: `cargo update quietbox-common`

# Conventions

- Commits: use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`, `style:`, `test:`) with an imperative, lowercase subject, e.g. `feat: add category-based blockcheck probes` or `refactor: extract shared config to quietbox-common`.
- `blockcheck` domains are only test probes. When Setup saves the `Automatic` profile, its domain list stays **empty**, which means all sites.
- The UI is Turkish only. Its own text is written in place; category names and errors from other crates are translated in `crates/ui-slint/src/turkish.rs`. Keep `quietbox-core` and `quietbox-common` language-neutral.
- Leave `DNS`, `DoH`, `DoT` and the CLI flags in "Teknik detaylar" untranslated.

## Slint UI (`crates/ui-slint/ui`)

- Material 3. Use the colour roles in `Theme.p`, never literal colours.
- Bottom bar: the active pill and hover/press layer wrap **only** the icon, never the label.
- Left navigation: keep a vertical gap between items so that a hovered one never touches the active one.
- Narrow windows must not shorten `Otomatik` needlessly: badges go on a second row.
- No raw CLI flags in the Setup progress text or anywhere outside "Teknik detaylar" and the profile editor.
- Check every UI change in headless renders at both `1000×680` and `400×700`, including scrolled to the bottom.

# Gotchas

- `"Otomatik"` is stored as `Automatic` in the config on purpose. Do not rename the stored key.
- The installed background service follows `~/.config/quietbox/config.toml` live. Set `XDG_CONFIG_HOME` to a temporary folder when running the app for a test, or you change the user's real connection.
- Setup and removing the service need the administrator password, so an agent cannot run them. Say that they were not tested.
- There is no render harness in the repo. Build a throwaway crate outside it, with a Slint `MinimalSoftwareWindow` and `build.rs` compiling `ui/app.slint` in the `material-dark` style.
- Replacing a Slint model rebuilds its rows, which closes open cards and loses unsaved edits. Update rows in place, as `changed()` in `controller.rs` does.
- Do not run `cargo fmt`: the code does not follow rustfmt.
