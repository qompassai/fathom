#!/usr/bin/env python3
"""Games-remainder fixtures: small deterministic synthetic inputs for the
games pack's non-Unity formats (glTF/GLB, Godot project, HTML5 shell,
RPG Maker MV tree, Spine/DragonBones skeleton, Tauri app shell).
Usage: gen_remainder.py <files_root>"""
import json, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def w(fid, name, data):
    d = root / fid
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    p.write_bytes(data)

# ---------------------------------------------------------------- glTF (JSON)
positions = struct.pack("<9f", 0, 0, 0, 1, 0, 0, 0, 1, 0)
indices = struct.pack("<3H", 0, 1, 2)
binbuf = positions + indices
gltf = {
    "asset": {"version": "2.0", "generator": "fathom-evals gen_remainder"},
    "scene": 0,
    "scenes": [{"nodes": [0]}],
    "nodes": [{"mesh": 0, "name": "Triangle"}],
    "meshes": [{"name": "TriMesh", "primitives": [
        {"attributes": {"POSITION": 0}, "indices": 1, "mode": 4}]}],
    "accessors": [
        {"bufferView": 0, "componentType": 5126, "count": 3, "type": "VEC3",
         "min": [0, 0, 0], "max": [1, 1, 0]},
        {"bufferView": 1, "componentType": 5123, "count": 3, "type": "SCALAR"}],
    "bufferViews": [
        {"buffer": 0, "byteOffset": 0, "byteLength": len(positions)},
        {"buffer": 0, "byteOffset": len(positions), "byteLength": len(indices)}],
    "buffers": [{"uri": "data:application/octet-stream;base64," + __import__("base64").b64encode(binbuf).decode(), "byteLength": len(binbuf)}],
}
w("gltf-minimal", "model.gltf", json.dumps(gltf, indent=1, sort_keys=True) + "\n")

# ---------------------------------------------------------------- GLB binary
gltf2 = dict(gltf)
gltf2["buffers"] = [{"byteLength": len(binbuf)}]
json_chunk = json.dumps(gltf2, sort_keys=True).encode()
json_chunk += b" " * ((4 - len(json_chunk) % 4) % 4)
bin_chunk = binbuf + b"\x00" * ((4 - len(binbuf) % 4) % 4)
total = 12 + 8 + len(json_chunk) + 8 + len(bin_chunk)
glb = struct.pack("<III", 0x46546C67, 2, total)
glb += struct.pack("<I4s", len(json_chunk), b"JSON") + json_chunk
glb += struct.pack("<I4s", len(bin_chunk), b"BIN\x00") + bin_chunk
w("glb-minimal", "model.glb", glb)

# ---------------------------------------------------------------- Godot project
w("godot-project", "project.godot",
  "; Engine configuration file.\n; It's best edited using the editor UI.\n\n"
  "config_version=5\n\n[application]\n\nconfig/name=\"Fixture Game\"\n"
  "run/main_scene=\"res://main.tscn\"\n\n[rendering]\n\nrenderer/rendering_method=\"gl_compatibility\"\n")
w("godot-project", "main.tscn",
  "[gd_scene load_steps=2 format=3 uid=\"uid://fixture0001\"]\n\n"
  "[ext_resource type=\"Script\" path=\"res://script.gd\" id=\"1\"]\n\n"
  "[node name=\"Main\" type=\"Node2D\"]\nscript = ExtResource(\"1\")\n")
w("godot-project", "script.gd",
  "extends Node2D\n\nfunc _ready() -> void:\n\tprint(\"fixture\")\n")
w("godot-project", "texture.ctex", b"GST2" + bytes(range(60)))

# ---------------------------------------------------------------- HTML5 shell
w("html5-shell", "index.html",
  "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
  "<title>Fixture Shell</title>\n<link rel=\"stylesheet\" href=\"style.css\">\n"
  "</head>\n<body>\n<canvas id=\"game\" width=\"640\" height=\"480\"></canvas>\n"
  "<script src=\"game.js\"></script>\n</body>\n</html>\n")
w("html5-shell", "game.js",
  "\"use strict\";\nconst canvas = document.getElementById(\"game\");\n"
  "const ctx = canvas.getContext(\"2d\");\nctx.fillStyle = \"#336699\";\n"
  "ctx.fillRect(0, 0, 640, 480);\nconsole.log(\"fixture boot\");\n")
w("html5-shell", "style.css",
  "html, body { margin: 0; background: #101418; }\ncanvas { display: block; }\n")

# ---------------------------------------------------------------- RPG Maker MV
system = {"gameTitle": "Fixture Quest", "versionId": 1, "locale": "en_US",
          "encryptionKey": "0123456789abcdeffedcba9876543210", "hasEncryptedImages": True,
          "hasEncryptedAudio": True,
          "startMapId": 1, "startX": 1, "startY": 1,
          "currencyUnit": "G", "partyMembers": [1]}
actors = [None, {"id": 1, "name": "Eric", "classId": 1, "initialLevel": 1,
                 "maxLevel": 99, "characterName": "Actor1", "characterIndex": 0,
                 "faceName": "Actor1", "faceIndex": 0, "battlerName": "Actor1_1",
                 "nickname": "", "profile": "", "note": "", "traits": [],
                 "equips": [1, 0, 0, 0, 0]}]
map001 = {"displayName": "Fixture Town", "width": 5, "height": 5,
          "scrollType": 0, "specifyBattleback": False, "battleback1Name": "",
          "battleback2Name": "", "bgm": {"name": "Town", "pan": 0, "pitch": 100, "volume": 90},
          "bgs": {"name": "", "pan": 0, "pitch": 100, "volume": 90},
          "disableDashing": False, "encounterList": [], "encounterStep": 30,
          "parallaxLoopX": False, "parallaxLoopY": False, "parallaxName": "",
          "parallaxShow": True, "parallaxSx": 0, "parallaxSy": 0,
          "tilesetId": 1, "data": [0] * 5 * 5 * 6,
          "events": [None, {"id": 1, "name": "Greeter", "note": "", "pages": [
              {"conditions": {"actorId": 1, "actorValid": False, "itemId": 1,
                              "itemValid": False, "selfSwitchCh": "A",
                              "selfSwitchValid": False, "switch1Id": 1,
                              "switch1Valid": False, "switch2Id": 1,
                              "switch2Valid": False, "variableId": 1,
                              "variableValid": False, "variableValue": 0},
               "directionFix": False, "image": {"characterIndex": 0,
               "characterName": "Actor1", "direction": 2, "pattern": 1, "tileId": 0},
               "list": [{"code": 101, "indent": 0, "parameters": ["Actor1", 0, 0, 2, ""]},
                        {"code": 401, "indent": 0, "parameters": ["Welcome to Fixture Town."]},
                        {"code": 401, "indent": 0, "parameters": ["Mind the slimes."]},
                        {"code": 0, "indent": 0, "parameters": []}],
               "moveFrequency": 3, "moveRoute": {"list": [{"code": 0, "parameters": []}],
               "repeat": True, "skippable": False}, "moveSpeed": 3, "moveType": 0,
               "priorityType": 1, "stepAnime": False, "through": False,
               "trigger": 0, "walkAnime": True}]}]}
w("rpgmaker-mv", "package.json",
  json.dumps({"name": "fixture-quest", "main": "www/index.html"}, indent=1) + "\n")
w("rpgmaker-mv", "Game.rpgproject", "RPGMV 1.6.2\n")
w("rpgmaker-mv", "www/index.html",
  "<!DOCTYPE html>\n<html>\n<head><meta charset=\"utf-8\"><title>Fixture Quest</title></head>\n"
  "<body style=\"background-color: black\"></body>\n</html>\n")
w("rpgmaker-mv", "www/data/System.json", json.dumps(system, sort_keys=True) + "\n")
w("rpgmaker-mv", "www/data/Actors.json", json.dumps(actors, sort_keys=True) + "\n")
w("rpgmaker-mv", "www/data/Map001.json", json.dumps(map001, sort_keys=True) + "\n")
w("rpgmaker-mv", "www/data/MapInfos.json", json.dumps([None, {"id": 1, "expanded": False, "name": "Fixture Town", "order": 1, "parentId": 0, "scrollX": 0, "scrollY": 0}], sort_keys=True) + "\n")
w("rpgmaker-mv", "www/data/CommonEvents.json", json.dumps([None], sort_keys=True) + "\n")
png_1x1 = bytes.fromhex(
    "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
    "1f15c4890000000a49444154789c63000100000500010d0a2db4000000"
    "0049454e44ae426082")
w("rpgmaker-mv", "www/img/faces/Actor1.png", png_1x1)
w("rpgmaker-mv", "www/audio/bgm/Town.ogg", b"OggS" + b"\x00" * 49)
_enc_hdr = bytes.fromhex("5250474d560000000000000000000000")
w("rpgmaker-mv", "www/audio/bgm/Town.ogg_", _enc_hdr + b"OggS" + b"\x00" * 49)
w("rpgmaker-mv", "www/img/faces/Actor1.png_", _enc_hdr + png_1x1)
w("rpgmaker-mv", "www/js/rpg_core.js", "function Decrypter() {};\nDecrypter.encryptionKey = \"0123456789abcdeffedcba9876543210\";\n")

# ---------------------------------------------------------------- Spine skeleton
spine = {"skeleton": {"hash": "fixturehash", "spine": "4.1.24", "x": -50,
                      "y": -10, "width": 100, "height": 180},
         "bones": [{"name": "root"}, {"name": "hip", "parent": "root", "x": 0, "y": 90}],
         "slots": [{"name": "body", "bone": "hip", "attachment": "body"}],
         "skins": [{"name": "default", "attachments": {"body": {"body": {
             "type": "region", "x": 0, "y": 40, "width": 60, "height": 80}}}}],
         "animations": {"idle": {"bones": {"hip": {"translate": [
             {"time": 0, "x": 0, "y": 0}, {"time": 1, "x": 0, "y": 4}]}}}}}
w("spine-skeleton", "hero_ske.json", json.dumps(spine, indent=1, sort_keys=True) + "\n")
w("spine-skeleton", "hero.atlas",
  "hero.png\nsize: 128,128\nformat: RGBA8888\nfilter: Linear,Linear\nrepeat: none\n"
  "body\n  rotate: false\n  xy: 1, 1\n  size: 60, 80\n  orig: 60, 80\n  offset: 0, 0\n  index: -1\n")

# ---------------------------------------------------------------- Tauri app
w("tauri-app", "tauri.conf.json",
  json.dumps({"productName": "FixtureApp", "version": "0.1.0",
              "identifier": "ai.qompass.fixture",
              "build": {"distDir": "../dist", "devPath": "http://localhost:1420"},
              "app": {"windows": [{"title": "FixtureApp", "width": 800, "height": 600}]},
              "bundle": {"active": True, "targets": "all"}}, indent=1, sort_keys=True) + "\n")
w("tauri-app", "dist/index.html",
  "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>FixtureApp</title></head>\n"
  "<body><div id=\"app\">fixture</div></body></html>\n")

# ---------------------------------------------------------------- PGMMV project
pgmmv = {"sceneList": [], "objectList": [], "animationList": [],
         "particleList": [], "tileList": [], "soundList": [],
         "player": {"name": "Fixture Player"}}
w("pgmmv-project", "project.json", json.dumps(pgmmv, indent=1, sort_keys=True) + "\n")

# ---------------------------------------------------------------- Python .pyc
import hashlib, importlib.util, marshal, py_compile, io as _io
_src = b"VALUE = 42\n\n\ndef answer():\n    return VALUE\n"
_code = compile(_src.decode(), "module.py", "exec")
_pyc = importlib.util.MAGIC_NUMBER + struct.pack("<I", 0b0001) + hashlib.sha256(_src).digest() + marshal.dumps(_code)
w("python-pyc", "module.pyc", _pyc)
w("python-pyc", "module.py", _src)

print("gen_remainder done")
