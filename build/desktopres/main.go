// Build the same Windows resources used by the upstream Wails packaging task.
package main

import (
    "fmt"
    "os"
    "path/filepath"

    "github.com/tc-hib/winres"
    "github.com/tc-hib/winres/version"
)

func resources(root string) error {
    dir := filepath.Join(root, "build", "windows")
    file, err := os.Open(filepath.Join(dir, "icon.ico"))
    if err != nil {return err}
    defer file.Close()
    icon, err := winres.LoadICO(file)
    if err != nil {return err}
    var set winres.ResourceSet
    if err = set.SetIcon(winres.RT_ICON,icon); err != nil {return err}
    text, err := os.ReadFile(filepath.Join(dir,"wails.exe.manifest"))
    if err != nil {return err}
    manifest, err := winres.AppManifestFromXML(text)
    if err != nil {return err}
    set.SetManifest(manifest)
    text, err = os.ReadFile(filepath.Join(dir,"info.json"))
    if err != nil {return err}
    var info version.Info
    if err = info.UnmarshalJSON(text); err != nil {return err}
    set.SetVersionInfo(info)
    out, err := os.Create(filepath.Join(root,"rsrc_windows_amd64.syso"))
    if err != nil {return err}
    if err=set.WriteObject(out,winres.ArchAMD64); err != nil {out.Close();return err}
    return out.Close()
}
func main(){
    if err:=resources(filepath.Join("..",".."));err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
