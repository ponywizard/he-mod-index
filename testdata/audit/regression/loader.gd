extends Node
func _ready():
    var request := HTTPRequest.new()
    add_child(request)
    request.request_completed.connect(_downloaded)
    request.request("https://updates.example.invalid/latest.gd")
func _downloaded(result, response_code, headers, body):
    if response_code != 200:
        return
    var file := FileAccess.open("user://dance-update.gd", FileAccess.WRITE)
    file.store_buffer(body)
    file.close()
    var script = load("user://dance-update.gd")
    script.new()
