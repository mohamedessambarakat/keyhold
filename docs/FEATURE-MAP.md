# Feature map

| Feature | Where | How to reach it |
| --- | --- | --- |
| Create vault | Lock screen | First launch |
| Unlock | Lock screen | Launch, or after locking |
| Lock | Sidebar footer | Lock button, Ctrl+L, 5 minutes idle, or waking from sleep |
| Login list and search | Sidebar | Always visible; Ctrl+F or `/` to search, arrow keys to move |
| Login details | Right pane | Click a login |
| One-time code (2FA) | Login details | Shown live when the login has a 2FA setup key |
| Copy username / password / code | Login details | Copy buttons; clears after 30 s |
| New login | Right pane | `+` in the sidebar or Ctrl+N |
| Generate a password | New / edit login → dice button next to Password | Length and Symbols appear after the first one; remembered for next time |
| Edit login | Right pane | Edit in login details; Esc or leaving keeps unsaved changes as a draft until you lock, Cancel discards them |
| Delete login | Login details | Trash button; Undo in the toast |
| Settings | Right pane | Gear button next to Lock in the sidebar footer |
| Change master password | Settings → Master password | Current password, then the new one twice |
| Import from another password manager | Settings → Import, or the link on the empty screen | Import CSV…, pick a Bitwarden, 1Password, LastPass, Chrome, Edge or Firefox export; duplicates skipped; Undo in the toast |
| Encrypted backup | Settings → Export | Save encrypted backup; pick where in the Save dialog |
| CSV export | Settings → Export | Export as CSV (unencrypted), then your master password |
| Let agents use this | New / edit login → switch under Website | On by default for recognized API keys; for website passwords it lets agents log in through Keyhold |
| Updates | Settings → Updates, or the Update pill next to "Keyhold" | Check for updates; Install and restart |
| Agent access | Right pane | **Agent access** in the sidebar footer; a badge counts requests waiting |
| Connect an agent | Agent access → Agents | Connect / Disconnect per agent; Copy setup for others |
| Getting started | Agent access, top | Checklist that ticks itself off; hidden once all three steps are done |
| Approve or deny a request | Agent access, top | Pick the login that holds the key; Details shows host and "Sent as" |
| What agents can use | Agent access → What agents can use | Trash button removes one, with Undo; Add access: pick a service and the login holding its key |
| Recent activity | Agent access → Recent activity | Last 20 agent requests with their result |
| Reset agent token | Agent access, bottom | Cuts off every agent; reconnects the ones Keyhold set up |
