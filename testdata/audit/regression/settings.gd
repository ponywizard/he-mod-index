extends Node
var enabled := true
func save_settings():
    var file = FileAccess.open("user://ribbon-dances-settings.json", FileAccess.WRITE)
    if file:
        file.store_string(JSON.stringify({"enabled": enabled}))
