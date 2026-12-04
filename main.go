package main

import (
	"embed"
	"log"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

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
	desktop := &DesktopService{}

	app := application.New(application.Options{
		Name:        "sgfg-ng",
		Description: "神龟翻滚 NextGen",
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: "115c0ac9-98a0-4909-8fbc-d8b4384410ce",
			OnSecondInstanceLaunch: func(data application.SecondInstanceData) {
				desktop.focus(requestedDesktopPage(data.Args))
			},
		},
		Services: []application.Service{
			application.NewService(svc),
			application.NewService(&TunService{mgr: mgr}),
			application.NewService(desktop),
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

	route := "/"
	if page := requestedDesktopPage(os.Args); page != "" {
		route += "#" + page
	}
	mainWindow := app.Window.NewWithOptions(application.WebviewWindowOptions{
		URL:              route,
		Title:            "神龟翻滚 SGFG-VUE " + Version,
		Width:            860,
		Height:           580,
		MinWidth:         760,
		MinHeight:        540,
		Frameless:        true,
		BackgroundColour: application.NewRGB(0xe8, 0xfa, 0xec),
	})
	mainWindow.OnWindowEvent(events.Common.WindowRuntimeReady, func(*application.WindowEvent) {
		desktop.attach(mainWindow)
	})
	ensureDesktopTray()

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
