# Тестові логи Pu1se

Згенеровано `python scripts/generate_test_logs.py`. Кожен файл можна завантажити в демо кнопкою вибору файлу.

| Файл | Сценарій | Що знаходить Pu1se |
|---|---|---|
| 01_ransomware_rdp.log | RDP brute force → PsExec на FILE-SRV-01, SQL-02, DC-02 → vssadmin + шифрування | 1 Critical (90) |
| 02_data_exfiltration_ssh.log | SSH brute force на bastion-02 → sudo, дамп БД, вивантаження назовні | 1 High (60) |
| 03_two_attacks_mixed.log | Дві атаки (RDP → Domain Admins; SSH → майнер) + невдалий брутфорс ботів | Critical + High + Low |
| 04_failed_bruteforce_only.log | Лише невдалі брутфорси | 2 Low |
| 05_benign_busy_day.log | Гучний робочий день без атак (2876 рядків) | 0 інцидентів, 1327 алертів відсіяно |
| 06_json_winlogbeat.jsonl | Атака у форматі JSON (Winlogbeat/SIEM) | 1 Critical (100) |
| 07_phishing_no_bruteforce.log | Фішинг → PowerShell → C2 → mimikatz, без брутфорсу | 0 — **межа MVP** (детекція стартує з brute force) |
| 08_edge_cases.log | Сміттєві рядки, некоректні дати, 9 спроб, повільний брутфорс | 0 інцидентів, 6 рядків нерозпізнано, без падіння |
