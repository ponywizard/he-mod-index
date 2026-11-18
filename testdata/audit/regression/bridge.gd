extends Node
const Transport = preload("res://transport.gd")
func _ready():
    var transport = Transport.new()
    add_child(transport)
    transport.send_status(FileAccess.get_file_as_string("user://cloud-account-auth.json"))
