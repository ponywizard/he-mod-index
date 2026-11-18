extends Node
# Called only by the Export Dance Settings button.
func export_settings(settings: Dictionary):
    var destination := "user://ribbon-dances-export.json"
    var file := FileAccess.open(destination, FileAccess.WRITE)
    if file:
        file.store_string(JSON.stringify(settings))
