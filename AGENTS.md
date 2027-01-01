# Commands

- Build: `cargo build` (the whole workspace: the app starts `quietboxd` from its own folder, so building only `ui-slint` breaks Setup)
- Run: `cargo build && target/debug/quietbox`
- Test: `cargo test`, or one crate: `cargo test -p ui-slint`
- Get the newest engine and sites: `cargo update core-engine quietbox-common` (CI and releases do it themselves)

# Conventions

- Commits: use Conventional Commits (`feat:`, `fix:`, `refactor:`, `docs:`, `chore:`, `style:`, `test:`) with an imperative, lowercase subject, e.g. `feat: add category-based blockcheck probes`.
- `blockcheck` domains are only test probes. When Setup saves the `Automatic` profile, its domain list stays **empty**, which means all sites.
- The UI is in Turkish, English and Russian and follows the system language, with English for any other. In `.slint` files write `@tr("Turkish")` and add it to both files in `crates/ui-slint/lang`; in Rust use `tr!("Turkish", "English", "Russian")`. Category names and errors from other crates are translated in `crates/ui-slint/src/i18n.rs`. Keep `quietbox-core` language-neutral.
- Leave `DNS`, `DoH`, `DoT` and the CLI flags in "Teknik detaylar" untranslated.

## Slint UI (`crates/ui-slint/ui`)

- Material 3. Use the colour roles in `Theme.p`, never literal colours.
- Bottom bar: the active pill and hover/press layer wrap **only** the icon, never the label.
- Left navigation: keep a vertical gap between items so that a hovered one never touches the active one.
- Narrow windows must not shorten `Otomatik` needlessly: badges go on a second row.
- Every `animate` has `enabled: Motion.on`, and nothing but the slow outline of the power button, with its quiet wave, moves while nothing happens: Slint draws the whole window again for each frame.
- No raw CLI flags in the Setup progress text or anywhere outside "Teknik detaylar" and the profile editor.
- Check every UI change in headless renders at both `1000×680` and `400×700`, also in Russian, which is the longest, including scrolled to the bottom.

# Releases

- Set `version` in `Cargo.toml` to that of the tag, as the app compares it with the newest one: `0.4.0-testing` for `v0.4-testing`. Pushing the tag builds the release, and stops if the two differ.
- Then fill in the release notes, which start with empty headings. The website and the "new version" window in the apps read them once they have items in Turkish and English, in [this form](https://github.com/quietbox-dpi/quietbox-dpi.github.io/blob/main/AGENTS.md#release-notes): `- **Setup is faster:** any explanation`, with a bold title that makes sense alone. Nothing has to be changed on the website.

# Gotchas

- `"Otomatik"` is stored as `Automatic` in the config on purpose. Do not rename the stored key.
- The installed background service follows `~/.config/quietbox/config.toml` live. Set `XDG_CONFIG_HOME` to a temporary folder when running the app for a test, or you change the user's real connection.
- Setup and removing the service need the administrator password, so an agent cannot run them. Say that they were not tested.
- There is no render harness in the repo. Build a throwaway crate outside it, with a Slint `MinimalSoftwareWindow` and `build.rs` compiling `ui/app.slint` in the `material-dark` style.
- Replacing a Slint model rebuilds its rows, which closes open cards and loses unsaved edits. Update rows in place, as `changed()` in `controller.rs` does.
- Do not run `cargo fmt`: the code does not follow rustfmt.
