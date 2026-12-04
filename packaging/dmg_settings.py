# dmgbuild layout for the Quantum Guard installer window.
# Run through release.sh, which passes: app, background, icon.
import os.path

app = defines["app"]
app_name = os.path.basename(app)

files = [app]
symlinks = {"Applications": "/Applications"}
icon = defines["icon"]
background = defines["background"]

format = "UDZO"
filesystem = "APFS"
show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
window_rect = ((200, 120), (640, 480))
default_view = "icon-view"
show_icon_preview = False
include_icon_view_settings = True
arrange_by = None
icon_size = 112
text_size = 13
label_pos = "bottom"
icon_locations = {app_name: (170, 200), "Applications": (470, 200)}
# No hide_extensions: it sets a Finder xattr on the app, which fails strict code-signature checks.
