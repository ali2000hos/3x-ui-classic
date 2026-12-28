package sub

func isRealityStream(stream map[string]any) bool {
	security, _ := stream["security"].(string)
	return security == "reality"
}
