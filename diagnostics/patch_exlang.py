#!/usr/bin/env python3
# Add 10 ExSpoofGui runtime-message strings to exlang.h: extend the enum and
# append the translations to all 15 language tables, preserving existing order.
import re, io, sys

PATH = "/home/claude/w2k-shim/include/exlang.h"
src = io.open(PATH, encoding="utf-8").read()

# New enum ids, inserted before EX_STR__COUNT.
NEW_IDS = [
    "EX_STR_GUI_MSG_NOSPOOF", "EX_STR_GUI_MSG_LAUNCHED", "EX_STR_GUI_MSG_NOCFG",
    "EX_STR_GUI_MSG_REMEMBERED", "EX_STR_GUI_MSG_PICKFIRST", "EX_STR_GUI_MSG_PICKREMOVE",
    "EX_STR_GUI_SAVED_EMPTY", "EX_STR_GUI_BROWSE_TITLE", "EX_STR_GUI_FILTER_PROGRAMS",
    "EX_STR_GUI_FILTER_ALL",
]

# Translations, in the SAME order as NEW_IDS, keyed by table variable name.
T = {
 "en": [
  "I couldn't start ExSpoof. Make sure ExSpoof.exe is next to this program.",
  "Launched. The program is starting with the version it expects.",
  "I couldn't run ExCompatCfg. Make sure it is next to this program.",
  "Remembered. This program will be spoofed every time it runs, while the resident is enabled.",
  "Please pick a program first (use Browse).",
  "Select a remembered program to remove.",
  "(nothing remembered yet)",
  "Choose a program",
  "Programs (*.exe)",
  "All files (*.*)",
 ],
 "fr": [
  "Je n'ai pas pu démarrer ExSpoof. Vérifiez qu'ExSpoof.exe est à côté de ce programme.",
  "Lancé. Le programme démarre avec la version qu'il attend.",
  "Je n'ai pas pu exécuter ExCompatCfg. Vérifiez qu'il est à côté de ce programme.",
  "Mémorisé. Ce programme sera usurpé à chaque exécution, tant que le résident est activé.",
  "Choisissez d'abord un programme (utilisez Parcourir).",
  "Sélectionnez un programme mémorisé à supprimer.",
  "(rien de mémorisé pour l'instant)",
  "Choisir un programme",
  "Programmes (*.exe)",
  "Tous les fichiers (*.*)",
 ],
 "de": [
  "ExSpoof konnte nicht gestartet werden. Stellen Sie sicher, dass ExSpoof.exe neben diesem Programm liegt.",
  "Gestartet. Das Programm startet mit der erwarteten Version.",
  "ExCompatCfg konnte nicht ausgeführt werden. Stellen Sie sicher, dass es neben diesem Programm liegt.",
  "Gemerkt. Dieses Programm wird bei jedem Start gefälscht, solange der Resident aktiviert ist.",
  "Bitte wählen Sie zuerst ein Programm (über Durchsuchen).",
  "Wählen Sie ein gemerktes Programm zum Entfernen.",
  "(noch nichts gemerkt)",
  "Programm auswählen",
  "Programme (*.exe)",
  "Alle Dateien (*.*)",
 ],
 "es": [
  "No pude iniciar ExSpoof. Asegúrese de que ExSpoof.exe esté junto a este programa.",
  "Iniciado. El programa arranca con la versión que espera.",
  "No pude ejecutar ExCompatCfg. Asegúrese de que esté junto a este programa.",
  "Recordado. Este programa se suplantará cada vez que se ejecute, mientras el residente esté activado.",
  "Elija primero un programa (use Examinar).",
  "Seleccione un programa recordado para quitar.",
  "(nada recordado todavía)",
  "Elegir un programa",
  "Programas (*.exe)",
  "Todos los archivos (*.*)",
 ],
 "it": [
  "Non è stato possibile avviare ExSpoof. Assicurati che ExSpoof.exe sia accanto a questo programma.",
  "Avviato. Il programma si avvia con la versione che si aspetta.",
  "Non è stato possibile eseguire ExCompatCfg. Assicurati che sia accanto a questo programma.",
  "Memorizzato. Questo programma verrà falsificato a ogni esecuzione, finché il residente è attivo.",
  "Scegli prima un programma (usa Sfoglia).",
  "Seleziona un programma memorizzato da rimuovere.",
  "(ancora niente memorizzato)",
  "Scegli un programma",
  "Programmi (*.exe)",
  "Tutti i file (*.*)",
 ],
 "pt": [
  "Não foi possível iniciar o ExSpoof. Verifique se o ExSpoof.exe está ao lado deste programa.",
  "Iniciado. O programa está iniciando com a versão que espera.",
  "Não foi possível executar o ExCompatCfg. Verifique se ele está ao lado deste programa.",
  "Lembrado. Este programa será falsificado sempre que for executado, enquanto o residente estiver ativado.",
  "Escolha primeiro um programa (use Procurar).",
  "Selecione um programa lembrado para remover.",
  "(nada lembrado ainda)",
  "Escolher um programa",
  "Programas (*.exe)",
  "Todos os arquivos (*.*)",
 ],
 "nl": [
  "ExSpoof kon niet worden gestart. Zorg dat ExSpoof.exe naast dit programma staat.",
  "Gestart. Het programma start met de versie die het verwacht.",
  "ExCompatCfg kon niet worden uitgevoerd. Zorg dat het naast dit programma staat.",
  "Onthouden. Dit programma wordt bij elke start vervalst, zolang de resident is ingeschakeld.",
  "Kies eerst een programma (gebruik Bladeren).",
  "Selecteer een onthouden programma om te verwijderen.",
  "(nog niets onthouden)",
  "Kies een programma",
  "Programma's (*.exe)",
  "Alle bestanden (*.*)",
 ],
 "ru": [
  "Не удалось запустить ExSpoof. Убедитесь, что ExSpoof.exe находится рядом с этой программой.",
  "Запущено. Программа запускается с нужной ей версией.",
  "Не удалось запустить ExCompatCfg. Убедитесь, что он находится рядом с этой программой.",
  "Запомнено. Эта программа будет подменяться при каждом запуске, пока включён резидент.",
  "Сначала выберите программу (кнопка «Обзор»).",
  "Выберите запомненную программу для удаления.",
  "(пока ничего не запомнено)",
  "Выберите программу",
  "Программы (*.exe)",
  "Все файлы (*.*)",
 ],
 "pl": [
  "Nie udało się uruchomić ExSpoof. Upewnij się, że ExSpoof.exe znajduje się obok tego programu.",
  "Uruchomiono. Program uruchamia się z oczekiwaną wersją.",
  "Nie udało się uruchomić ExCompatCfg. Upewnij się, że znajduje się obok tego programu.",
  "Zapamiętano. Ten program będzie podmieniany przy każdym uruchomieniu, dopóki rezydent jest włączony.",
  "Najpierw wybierz program (użyj Przeglądaj).",
  "Wybierz zapamiętany program do usunięcia.",
  "(jeszcze nic nie zapamiętano)",
  "Wybierz program",
  "Programy (*.exe)",
  "Wszystkie pliki (*.*)",
 ],
 "tr": [
  "ExSpoof başlatılamadı. ExSpoof.exe'nin bu programın yanında olduğundan emin olun.",
  "Başlatıldı. Program beklediği sürümle başlıyor.",
  "ExCompatCfg çalıştırılamadı. Bu programın yanında olduğundan emin olun.",
  "Hatırlandı. Bu program, yerleşik etkin olduğu sürece her çalıştığında taklit edilecek.",
  "Önce bir program seçin (Gözat'ı kullanın).",
  "Kaldırmak için hatırlanan bir program seçin.",
  "(henüz hiçbir şey hatırlanmadı)",
  "Bir program seçin",
  "Programlar (*.exe)",
  "Tüm dosyalar (*.*)",
 ],
 "ja": [
  "ExSpoof を起動できませんでした。ExSpoof.exe がこのプログラムの隣にあることを確認してください。",
  "起動しました。プログラムは期待するバージョンで起動しています。",
  "ExCompatCfg を実行できませんでした。このプログラムの隣にあることを確認してください。",
  "記憶しました。常駐が有効な間、このプログラムは実行するたびに偽装されます。",
  "先にプログラムを選んでください（「参照」を使用）。",
  "削除する記憶済みプログラムを選んでください。",
  "（まだ何も記憶されていません）",
  "プログラムを選択",
  "プログラム (*.exe)",
  "すべてのファイル (*.*)",
 ],
 "ko": [
  "ExSpoof를 시작할 수 없습니다. ExSpoof.exe가 이 프로그램 옆에 있는지 확인하세요.",
  "시작되었습니다. 프로그램이 기대하는 버전으로 시작됩니다.",
  "ExCompatCfg를 실행할 수 없습니다. 이 프로그램 옆에 있는지 확인하세요.",
  "기억했습니다. 상주가 사용 설정된 동안 이 프로그램은 실행할 때마다 위장됩니다.",
  "먼저 프로그램을 선택하세요(찾아보기 사용).",
  "제거할 기억된 프로그램을 선택하세요.",
  "(아직 기억된 항목 없음)",
  "프로그램 선택",
  "프로그램 (*.exe)",
  "모든 파일 (*.*)",
 ],
 "zh_cn": [
  "无法启动 ExSpoof。请确保 ExSpoof.exe 与此程序在一起。",
  "已启动。程序正在以它期望的版本启动。",
  "无法运行 ExCompatCfg。请确保它与此程序在一起。",
  "已记住。只要常驻程序处于启用状态，此程序每次运行都会被伪装。",
  "请先选择一个程序（使用“浏览”）。",
  "请选择要删除的已记住程序。",
  "（尚未记住任何内容）",
  "选择程序",
  "程序 (*.exe)",
  "所有文件 (*.*)",
 ],
 "zh_tw": [
  "無法啟動 ExSpoof。請確認 ExSpoof.exe 與此程式放在一起。",
  "已啟動。程式正以它預期的版本啟動。",
  "無法執行 ExCompatCfg。請確認它與此程式放在一起。",
  "已記住。只要常駐程式處於啟用狀態，此程式每次執行都會被偽裝。",
  "請先選擇一個程式（使用「瀏覽」）。",
  "請選擇要移除的已記住程式。",
  "（尚未記住任何項目）",
  "選擇程式",
  "程式 (*.exe)",
  "所有檔案 (*.*)",
 ],
 "ar": [
  "تعذّر بدء ExSpoof. تأكّد من وجود ExSpoof.exe بجانب هذا البرنامج.",
  "تم التشغيل. يبدأ البرنامج بالإصدار الذي يتوقّعه.",
  "تعذّر تشغيل ExCompatCfg. تأكّد من وجوده بجانب هذا البرنامج.",
  "تم التذكّر. سيتم انتحال هذا البرنامج في كل مرة يعمل فيها، طالما أن المقيم مُمكَّن.",
  "اختر برنامجًا أولاً (استخدم استعراض).",
  "اختر برنامجًا متذكَّرًا لإزالته.",
  "(لا شيء متذكَّر بعد)",
  "اختيار برنامج",
  "البرامج (*.exe)",
  "كل الملفات (*.*)",
 ],
}

# 1) Extend the enum: insert the new ids before EX_STR__COUNT.
enum_block = "    " + ", ".join(NEW_IDS[:6]) + ",\n    " + ", ".join(NEW_IDS[6:]) + ",\n\n    EX_STR__COUNT"
src, n = re.subn(r"\n\s*EX_STR__COUNT", "\n\n    /* ExSpoofGui runtime messages (added) */\n" + enum_block, src, count=1)
assert n == 1, "enum EX_STR__COUNT anchor not found"

# 2) Append translations to each table, before its closing '};'.
def c_escape(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')

for lang, strings in T.items():
    assert len(strings) == len(NEW_IDS), lang
    marker = "static const WCHAR *const kStr_%s[EX_STR__COUNT] = {" % lang
    start = src.find(marker)
    assert start != -1, "table not found: " + lang
    close = src.find("\n};", start)
    assert close != -1, "close not found: " + lang
    lines = "    /* ExSpoofGui runtime messages */\n"
    lines += "".join('    L"%s",\n' % c_escape(s) for s in strings)
    src = src[:close+1] + lines + src[close+1:]

io.open(PATH, "w", encoding="utf-8").write(src)
print("patched: +%d enum ids, +%d tables x %d strings" % (len(NEW_IDS), len(T), len(NEW_IDS)))
