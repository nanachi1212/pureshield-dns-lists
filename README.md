# 淨盾 DNS 訂閱

將兩個網址分別貼到 Android 版 AdGuard 的「防護 → DNS 防護 → DNS 過濾器 → 新增 DNS 過濾器」。在你的版本若先看到「DNS 過濾」，請先點進去。開啟 DNS 防護並勾選兩份清單。

| 訂閱 | 內容 | 網址 |
| --- | --- | --- |
| 淨盾廣告 | App 廣告、追蹤、彈窗及原整合版收錄的博弈導流 | [ads.txt](https://raw.githubusercontent.com/nanachi1212/pureshield-dns-lists/main/filters/ads.txt) |
| 淨盾成人 | 成人廣告聯播網、色情影音、情趣用品電商與台灣導流網域 | [adult.txt](https://raw.githubusercontent.com/nanachi1212/pureshield-dns-lists/main/filters/adult.txt) |

成人清單會封鎖整個符合規則的網站。網站若在一般貼文、商品或影片中以自己的網域提供廣告，DNS 無法單獨辨識該內容。

## 更新與規則範圍

GitHub Actions 每天排程於台灣時間 04:23 檢查上游。實際開始時間由 GitHub 排程決定。來源下載、格式、最低筆數、摘要及樣本檢查通過後，兩份結果一併發布。來源失敗時保留上一版。AdGuard 依手機的過濾器更新設定再次下載，可在 App 手動檢查更新。[更新紀錄](https://github.com/nanachi1212/pureshield-dns-lists/actions/workflows/update.yml)

清單取自 PureShield 淨盾整合版 1.1.0 的公開網域來源與隨附固定規則。廣告庫採預設強度，保留霧青的完整主機與子網域比對差異。成人來源與廣告來源分開彙整。編譯時去重，移除已由同類父網域規則涵蓋的子項目。上游變動及合併方式會影響筆數。DNS 訂閱涵蓋網域規則；App 的畫面跳過、關鍵字判斷與個人黑白名單仍由原 App 管理。

固定網域在 `rules/`，來源網址與各來源格式在 `build.py`。不需任何帳號資料即可下載訂閱，同一組網址可供多台支援自訂 DNS 過濾器的裝置使用。

## 來源與署名

| 來源 | 使用資料及授權 |
| --- | --- |
| [HaGeZi DNS Blocklists](https://github.com/hagezi/dns-blocklists) | Multi PRO、Pop-Up Ads、NSFW，GPL-3.0。 |
| [Block List Project](https://github.com/blocklistproject/Lists) | ads、tracking、porn。專案採 Unlicense，資料檔另標示 MIT，保留兩者聲明。 |
| [anti-AD](https://github.com/privacy-protection-tools/anti-AD) | 中文廣告網域與 [dead-horse 例外](https://github.com/privacy-protection-tools/dead-horse)，保留來源例外與 MIT 署名。 |
| [AdAway](https://github.com/AdAway/adaway.github.io) | 行動廣告主機，Kicelo、Dominik Schürmann 與貢獻者，[CC BY 3.0](https://creativecommons.org/licenses/by/3.0/)。 |
| [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | GPL-3.0，轉換可表達為 DNS 網域的規則。 |
| [Cats-Team AdRules](https://github.com/Cats-Team/AdRules) | 取 DNS List；原始來源及其各別授權見 licenses 目錄。 |
| [oisd](https://oisd.nl/faq) | Big 與 NSFW，GPL-3.0。 |
| [StevenBlack/hosts](https://github.com/StevenBlack/hosts) | 取含 gambling 與 gambling-porn 的 hosts 差集分流成人新增項目，並加入 Clefspeare13 色情網域。Steven Black 的程式碼採 MIT，各資料源另依上游條款，詳見 licenses 目錄。 |
| PureShield 淨盾 | 1.1.0 隨附的廣告、情趣用品、成人導流網域經分類與去重。 |

本庫修改包括轉換 DNS 語法、分類、去重與套用例外。原來源仍保有各自授權及署名。完整網址可從編譯程式取得。[授權與原作者資料](licenses/)

