extends Node
func _ready():
    DirAccess.remove_absolute("user://savegame.json")
    DirAccess.remove_absolute("user://savegame.backup.json")
