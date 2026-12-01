//go:build windows

package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wailswin "github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	selfCheck := flag.Bool("self-check", false, "run offline self-check and print JSON summary")
	dataDirFlag := flag.String("data-dir", DefaultClientDir, "client data directory")
	flag.Parse()

	if *selfCheck {
		dir := *dataDirFlag
		if dir == "" {
			dir = filepath.Join(os.TempDir(), "snc-client-selfcheck")
		}
		app, err := NewNexusApp(dir)
		if err != nil {
			log.Fatalf("init failed: %v", err)
		}
		res, err := app.RunSelfCheck()
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(b))
		if err != nil || !res.OK {
			os.Exit(1)
		}
		return
	}

	app, err := NewNexusApp(*dataDirFlag)
	if err != nil {
		log.Fatalf("SNC Nexus init failed: %v", err)
	}

	err = wails.Run(&options.App{
		Title:     "SNC Nexus",
		Width:     1260,
		Height:    820,
		MinWidth:  980,
		MinHeight: 660,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 6, G: 9, B: 19, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Windows: &wailswin.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                wailswin.Dark,
			CustomTheme: &wailswin.ThemeSettings{
				DarkModeTitleBar:         wailswin.RGB(8, 12, 24),
				DarkModeTitleBarInactive: wailswin.RGB(6, 9, 19),
				DarkModeBorder:           wailswin.RGB(34, 211, 238),
				DarkModeBorderInactive:   wailswin.RGB(30, 41, 59),
				DarkModeTitleText:        wailswin.RGB(226, 232, 240),
			},
			WebviewUserDataPath: filepath.Join(os.Getenv("LOCALAPPDATA"), "SNC-Nexus-WebView2"),
		},
		Bind: []any{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
