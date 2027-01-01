#!/usr/bin/env python3
"""Generate tables.rs for wavehold-full from the measured JSON DBs (numbers
only, generic labels) + the sinkaId evolution map from WeaponScrData
MonoBehaviour typetrees."""
import json, os, glob
SEAT = os.path.expanduser("~/.local/share/pax/pixelart-glory-survivors-20261220")
DATA = None
for root, dirs, files in os.walk(os.path.join(SEAT, "extract")):
    if "weaponDB.json" in files: DATA = root
def load(n):
    return json.load(open(os.path.join(DATA, n)))
def f(v): return f"{float(v):.2f}"

out = []
out.append("// GENERATED from the measured JSON data tables (numbers only). Do not edit by hand.")
runners = load("playerDB.json")["PlayerDataList"]
out.append("#[derive(Clone, Copy)]\npub struct Runner { pub hp:i32, pub atk:i32, pub def:i32, pub speed:f64, pub hp_recovery:f64, pub critical:f64, pub dash:f64, pub dash_cd:i32, pub luck:f64, pub exp_amount:f64, pub gold_amount:f64, pub acq_scope:f64, pub atk_cooldown:f64, pub invuln:i32, pub init_weapon:i32, pub weapon_cap:usize, pub ornament_cap:usize, pub building_cap:usize, pub open_gold:i64, pub item_cand:i32 }")
out.append("pub const RUNNERS: &[Runner] = &[")
for r in runners:
    out.append(f" Runner{{hp:{r['hp']},atk:{r['atk']},def:{r['def']},speed:{f(r['speed'])},hp_recovery:{f(r['hpRecovery'])},critical:{f(r['critical'])},dash:{f(r['dash'])},dash_cd:{int(r['dashCooldown'])},luck:{f(r['luck'])},exp_amount:{f(r['expAmount'])},gold_amount:{f(r['goldAmount'])},acq_scope:{f(r['acquisitionScope'])},atk_cooldown:{f(r['atkCooldown'])},invuln:{int(r['invincibleFlame'])},init_weapon:{r['initWeaponId']},weapon_cap:{int(r['weaponHaves'])},ornament_cap:{int(r['ornamentHaves'])},building_cap:{int(r['buildingHaves'])},open_gold:{r['openGold']},item_cand:{int(r['itemCand'])}}},")
out.append("];")
enemies = load("enemyDB.json")["EnemyDataList"]
out.append("#[derive(Clone, Copy)]\npub struct Foe { pub id:i32, pub hp:i32, pub atk:i32, pub def:i32, pub speed:f64, pub search:f64, pub fly:bool }")
out.append("pub const FOES: &[Foe] = &[")
for e in enemies:
    fly = "true" if e.get("moveType") != "歩行" else "false"
    out.append(f" Foe{{id:{e['id']},hp:{e['hp']},atk:{e['atk']},def:{e['def']},speed:{f(e['speed'])},search:{f(e['searchRange'])},fly:{fly}}},")
out.append("];")
def arm_rows(key, fname):
    rows = load(fname)
    if isinstance(rows, dict): rows = next(v for v in rows.values() if isinstance(v, list))
    if key == "WEAPONS":
        out.append("#[derive(Clone, Copy)]\npub struct Arm { pub id:i32, pub lv:i32, pub atk:f64, pub keep:i32, pub count:i32, pub rapid:i32, pub cool:i32, pub range:f64, pub kb:f64, pub slow_p:i32, pub slow_f:i32, pub stun_p:i32, pub stun_f:i32, pub get_p:i32 }")
    out.append(f"pub const {key}: &[Arm] = &[")
    for r in rows:
        out.append(f" Arm{{id:{r['id']},lv:{r['lv']},atk:{f(r['atk'])},keep:{r['atkKeepTime'] if 'atkKeepTime' in r else r.get('keepFlame',0)},count:{r['atkCount']},rapid:{r['rapidFlame']},cool:{r['atkCoolTime']},range:{f(r['atkRange'])},kb:{f(r['knockback'])},slow_p:{r['slowProbability']},slow_f:{r['slowFlame']},stun_p:{r['stunProbability']},stun_f:{r['stunFlame']},get_p:{r.get('getProbability',0)}}},")
    out.append("];")
arm_rows("WEAPONS", "weaponDB.json")
arm_rows("BUILDINGS", "buildingDB.json")
orns = load("omamentDB.json")["OrnamentDataList"]
out.append("#[derive(Clone, Copy)]\npub struct Orn { pub id:i32, pub lv:i32, pub atk_up:i32, pub def:i32, pub max_hp:i32, pub speed:i32, pub critical:i32, pub luck:i32, pub exp:i32, pub gold:i32, pub acq:i32, pub dash_cd:i32, pub cooldown:i32 }")
out.append("pub const ORNAMENTS: &[Orn] = &[")
for r in orns:
    out.append(f" Orn{{id:{r['id']},lv:{r['lv']},atk_up:{r['atkUp']},def:{r['def']},max_hp:{r['maxHp']},speed:{r['speed']},critical:{r['critical']},luck:{r['luckCng']},exp:{r['expAmountCng']},gold:{r['goldAmountCng']},acq:{r['itemGetRangeCng']},dash_cd:{r['dashCooldownCng']},cooldown:{r['cooldownCng']}}},")
out.append("];")
stages = load("stageDB.json")["StageDataList"]
out.append("#[derive(Clone, Copy)]\npub struct WaveRow { pub stage:i32, pub wave:i32, pub ids:[i32;4], pub weights:[i32;4], pub boss:i32, pub generate:i32, pub base_hp:i32 }")
out.append("pub const WAVES: &[WaveRow] = &[")
for s in stages:
    ids = [s[f"enemy{i}Id"] for i in range(1,5)]; w = [s[f"enemy{i}_Hindo"] for i in range(1,5)]
    out.append(f" WaveRow{{stage:{s['id']},wave:{s['wave']},ids:{ids},weights:{w},boss:{s['bossId']},generate:{s['waveGenerate']},base_hp:{s['baseHp']}}},".replace("'", ""))
out.append("];")
exp = load("expDB.json")["ExpDataList"]
vals = [int(r["exp"]) for r in sorted(exp, key=lambda r: r["lv"])]
out.append(f"pub const EXP_CURVE: &[i32] = &{vals};".replace("'", ""))
info = load("stageInformation.json")["StageInformationDataList"]
out.append(f"pub const STAGE_OPEN_GOLD: &[i64] = &{[r['openGold'] for r in info]};".replace("'", ""))
gs = load("gameSetting.json")
out.append(f"pub const ENEMY_ATK_FLAME: i32 = {gs.get('enemyAtkFlame',10)};")
# evolution map from WeaponScrData typetrees
sinka = {}
ttdir = os.path.join(SEAT, "extracted", "monobehaviours-perfile")
for p in glob.glob(os.path.join(ttdir, "*WeaponScrObj_*.json")):
    try:
        tt = json.load(open(p))
        for row in tt.get("scrDatas", []):
            wid = row.get("id"); s = row.get("sinkaId")
            if wid and s: sinka[int(wid)] = int(s)
    except Exception: pass
pairs = ",".join(f"({k},{v})" for k, v in sorted(sinka.items()))
out.append(f"pub const SINKA: &[(i32,i32)] = &[{pairs}];")
open(os.path.join(SEAT, "build-full", "src", "tables.rs"), "w").write("\n".join(out) + "\n")
print("runners", len(runners), "foes", len(enemies), "exp total", sum(vals), "sinka", sinka)
import collections
print("weapon ids", len(set(r['id'] for r in load('weaponDB.json')['WeaponDataList'])),
      "building ids", len(set(r['id'] for r in load('buildingDB.json')['BuildingDataList'])),
      "ornament ids", len(set(r['id'] for r in load('omamentDB.json')['OrnamentDataList'])),
      "waves", len(stages))
