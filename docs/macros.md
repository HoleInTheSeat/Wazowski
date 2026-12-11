# Macros

A **macro** is a saved sequence of steps (keystrokes/commands) you can replay into
terminals — for example, a login dance, a set of show-commands, or a config
snippet you paste into many switches.

![Macros view](images/macros.png)

## Managing macros

Open the **Macros** view (📜):

- **New macro** (**+**): give it a name, add steps, and pick an icon/color.
- **Description** (optional): a free-text note shown as the macro's hover tooltip
  in the list. Leave it blank and the macro has no tooltip.
- Each macro has a right-click menu with **Edit…**, **Duplicate**, and **Delete**
  (generic actions, alphabetical, as elsewhere).
- Filter the list with the search box.

## Folders

Organize macros into **folders** (nestable), just like the session manager:

- **New folder** (the folder button in the header) creates one at the root;
  right-click a folder for **New subfolder…**, **Edit…** (rename it — names can't
  contain `/` — and set an icon, color and hover description, like session
  folders), and **Delete folder**
  (deleting a folder moves its macros back to the root — the macros aren't lost).
- **Double-click** a folder name (or click its triangle) to expand/collapse it.
- **Drag** a macro onto a folder to move it there; a macro's right-click menu has
  **Move to root** to take it back out.

## Selecting several

Click a macro to select it, **Ctrl-click** to add or remove one, and
**Shift-click** to select a range. Right-click any selected macro to act on all
of them: **Delete**, **Duplicate**, **Export selected…**, **Move to**, or
**Set color / icon…**. Folders work the same way (select folders, then
right-click for **Move folders to** or **Set color / icon…**). Selecting macros
clears a folder selection and vice versa, just like the session list.

## Import & export

The Macros header has **Import** and **Export** buttons:

- **Export** saves all your macros (and folders, with their icons, colors and descriptions) to a `.toml` file you choose.
  It first warns that the file is **plain, unencrypted text** — every step's typed
  text is saved as-is — so check that no macro contains passwords or tokens before
  sharing it.
- **Import** appends the macros from a `.toml` file you pick.

## Running a macro

Double-click a macro to run it on the **active terminal**, or use its right-click
menu to choose a target:

- **Run on active terminal** — just the focused pane.
- **Run on this tab's panes** — every pane in the current tab.
- **Run on all terminals** — every open terminal.

Running from the menu always shows a **confirmation** first, listing the steps and
where they'll go, so a macro can't fire somewhere unexpected.

Jump to the Macros pane with `Ctrl+Shift+3` (rebindable in
[Settings → Keybindings](keybindings.md)).

## Macro shortcuts

A macro can have its own keyboard shortcut, set in the macro editor (**Keyboard
shortcut → click, then press the keys**; **Clear** to unbind). The shortcut runs
the macro on the **active terminal**, without a confirmation, and only fires while
a terminal tab has keyboard focus — so it never clashes with typing in the
sidebar, a filter box, or a dialog. Pick a combination that doesn't collide with a
built-in shortcut (those win).

## Tips

- Combine macros with **broadcast** / multi-pane targets to push the same change
  across many devices at once (see [Terminal](terminal.md)).
- Because running asks for confirmation and shows the target, it's safe to keep
  destructive macros around — you'll see exactly what will happen before it runs.
