# PGMMV project.json — field map (from Slave Farm Maker v1.0.6, 2026-12-20)

Top-level keys of record (66): version / nxPlayerVersion (1.0.6),
gameVersion, gameType, playerCount, screenWidth/Height (1280×720),
tileWidth/Height (48), mode30Fps / fix60FpsMode flags, inputMapping
(inputMappingList + systemInputMappingList + operationKeyList),
soundSetting (bgmVolume/seVolume/voiceVolume), gameInformation
(title/author/genre/description/mainLanguage/language[]).

System lists: sceneList (each with layer1/layer2, bgmId, gravity,
tileset ref, scenePartList), objectList, objectGroup, animationList,
animationOnlyList, tilesetList + tileGroup, imageList, fontList
(letterLayout glyph tables — the source of false-positive age-kanji
sweep hits), textList (name + text{ja_JP,en_US,zh_CN}), movieList,
bgmList, seList, voiceList, variableList (name + initialValue),
switchList (name), pluginList (name + srcFilename), databaseList,
transitionPortalList, transitionFlow, playerCharacter[4],
animParticleImageList, actionProgramSetting.

Save files (decrypted play_*.json) keys: sceneData, playerDataList,
initObjDataList, initEndTakeoverObjList, reappearDataList,
notReappearDataList, commandReappearDataList, scriptPluginInternals.
