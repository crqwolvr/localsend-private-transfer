# LocalSend Private Transfer

## English

This fork extends LocalSend v1.19.0 on Windows and Android.

- **Send and decrypt.** Select a file and enter a password before sending. An unmodified LocalSend receiver can save the attachment under a random filename. To restore the original name and contents, open **Decrypt file** in this fork and enter the same password.
- **Attachment format.** Each file gets a fresh random salt. Argon2id derives keys with 64 MiB of memory, three iterations and one lane. Camellia-256-CTR encrypts the data and HMAC-SHA-256 authenticates each page. The original filename and length are encrypted. Padding rounds the attachment size up to a multiple of 64 KiB, so its approximate size remains visible.
- **Send later.** Both ordinary and password-encrypted files can be staged locally as ciphertext. When the app is in the foreground and discovers the recipient, it asks before sending. Ordinary queued transfers deliver the original file and keep the source. Encrypted queued transfers delete an unchanged source after confirmed delivery. For an immediate encrypted transfer, deletion is optional.
- **Local settings and privacy.** In-app receive history is disabled. Windows users can opt into starting at sign-in. The operating system, backups and the receiving app may keep their own copies or records. The custom attachment format has not undergone an independent security audit.

## Français

Cette version dérivée de LocalSend v1.19.0 ajoute les fonctions suivantes sous Windows et Android.

- **Envoyer et déchiffrer.** Choisissez un fichier et saisissez un mot de passe avant l’envoi. Une installation standard de LocalSend peut recevoir la pièce jointe sous un nom aléatoire. Pour retrouver le nom et le contenu d’origine, ouvrez la fonction de déchiffrement de cette version et saisissez le même mot de passe.
- **Format des pièces jointes.** Chaque fichier reçoit un nouveau sel aléatoire. Argon2id dérive les clés avec 64 Mio de mémoire, trois itérations et un degré de parallélisme de 1. Camellia-256-CTR chiffre les données et HMAC-SHA-256 authentifie chaque page. Le nom et la taille d’origine sont chiffrés. Le remplissage arrondit la taille au multiple supérieur de 64 Kio, ce qui laisse apparaître un ordre de grandeur.
- **Envoi différé.** Les fichiers ordinaires et les pièces jointes protégées par mot de passe sont chiffrés dans la file d’attente locale. Lorsque l’application est au premier plan et détecte le destinataire, elle demande confirmation. Un envoi ordinaire transmet le fichier en clair au destinataire via HTTPS et conserve l’original. Un envoi chiffré différé supprime l’original après confirmation de réception si son contenu est resté identique. Pour un envoi chiffré immédiat, cette suppression est facultative.
- **Réglages et confidentialité.** L’historique des réceptions est désactivé dans l’application. Sous Windows, le démarrage à l’ouverture de session est facultatif. Le système, les sauvegardes et l’application destinataire peuvent conserver des copies ou des traces. Le format de chiffrement des pièces jointes n’a pas fait l’objet d’un audit de sécurité indépendant.

## 繁體中文

此版本以 LocalSend v1.19.0 為基礎，為 Windows 和 Android 加入以下功能。

- **加密傳輸與解密。** 選擇檔案並輸入密碼後即可傳送。使用原版 LocalSend 的收件者也能收到一個隨機命名的附件。要還原原始檔名與內容，請在此版本開啟解密功能，輸入傳送時設定的密碼。
- **附件格式。** 每個檔案都會產生新的隨機鹽值。Argon2id 使用 64 MiB 記憶體、三次迭代及一條運算通道衍生金鑰。Camellia-256-CTR 加密資料，HMAC-SHA-256 逐頁驗證完整性。原始檔名與長度一併加密，附件大小向上填充至 64 KiB 的倍數，仍可看出大致大小。
- **待傳送佇列。** 一般檔案與密碼加密附件都以密文暫存在本機。應用程式位於前景並偵測到收件裝置時，會先詢問是否傳送。一般待傳送工作會送出原始內容並保留來源檔。加密待傳送工作會在確認送達後刪除內容未變的來源檔。立即加密傳輸則可自行選擇是否刪除。
- **設定與隱私。** 應用程式已停用接收紀錄。Windows 可選擇在登入時啟動。作業系統、備份與收件端應用程式仍可能保留副本或紀錄。此自訂附件格式尚未經過獨立安全稽核。

## 한국어

이 포크는 LocalSend v1.19.0을 기반으로 Windows와 Android에 다음 기능을 추가합니다.

- **암호화 전송과 복호화.** 파일을 선택하고 비밀번호를 입력한 뒤 전송합니다. 기존 LocalSend 앱에서도 임의의 이름이 붙은 첨부 파일을 받을 수 있습니다. 원래 파일 이름과 내용을 복원하려면 이 포크에서 파일 복호화 기능을 열고 같은 비밀번호를 입력하세요.
- **첨부 파일 형식.** 파일마다 새로운 무작위 솔트를 생성합니다. Argon2id는 메모리 64 MiB, 반복 횟수 3회, 병렬도 1로 키를 유도합니다. Camellia-256-CTR로 데이터를 암호화하고 HMAC-SHA-256으로 각 페이지의 무결성을 검증합니다. 원래 이름과 길이도 암호화합니다. 파일 크기를 64 KiB의 배수로 올림해도 대략적인 크기는 드러납니다.
- **나중에 보내기.** 일반 파일과 비밀번호로 암호화한 첨부 파일은 모두 기기의 대기열에 암호화된 상태로 저장됩니다. 앱이 화면에 열려 있고 수신 기기를 발견하면 전송 여부를 물어봅니다. 일반 파일은 수신자에게 원래 내용으로 전달되며 원본도 보관합니다. 암호화 전송을 예약하면 수신이 확인된 뒤 내용이 바뀌지 않은 원본을 삭제합니다. 즉시 암호화 전송에서는 원본 삭제 여부를 선택할 수 있습니다.
- **설정과 개인정보.** 앱의 수신 기록 저장을 껐습니다. Windows에서는 로그인할 때 앱을 자동으로 시작할 수 있습니다. 운영체제, 백업 또는 수신 앱에는 사본이나 기록이 남을 수 있습니다. 이 첨부 파일 형식은 독립적인 보안 감사를 받지 않았습니다.
