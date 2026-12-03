package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"

	"sgfg-ng/internal/proxy"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if !normalUserStartup() {
		return
	}
	// A loopback port is not proof of ownership. Never disable someone else's system proxy at startup.

	mgr := proxy.NewPersistentManager()
	svc := NewProxyService(mgr)

	app := application.New(application.Options{
		Name:        "sgfg-ng",
		Description: "神龟翻滚 NextGen",
		Services: []application.Service{
			application.NewService(svc),
			application.NewService(&TunService{mgr: mgr}),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		OnShutdown: func() {
			mgr.Shutdown()
		},
	})

	mgr.SetEmitter(func(name string, data ...any) {
		app.Event.Emit(name, data...)
	})
	svc.attachApp(app)

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "神龟翻滚 SGFG-VUE " + Version,
		Width:            860,
		Height:           580,
		MinWidth:         760,
		MinHeight:        540,
		Frameless:        true,
		BackgroundColour: application.NewRGB(0xe8, 0xfa, 0xec),
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
