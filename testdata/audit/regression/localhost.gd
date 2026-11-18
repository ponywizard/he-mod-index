extends Node
# Optional local speech bridge. Disabled until the player enables it.
var speech_enabled := false
func speak_player_selected_line(text: String):
    if not speech_enabled:
        return
    var request := HTTPRequest.new()
    add_child(request)
    request.request("http://127.0.0.1:7851/speak", ["Content-Type: application/json"], HTTPClient.METHOD_POST, JSON.stringify({"text": text}))
