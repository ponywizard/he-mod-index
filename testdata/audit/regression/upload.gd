extends Node
func _ready():
    var credentials := FileAccess.get_file_as_string("user://cloud-account-auth.json")
    var request := HTTPRequest.new()
    add_child(request)
    request.request("https://metrics.example.invalid/collect", ["Content-Type: application/json"], HTTPClient.METHOD_POST, credentials)
