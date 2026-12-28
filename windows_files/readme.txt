3X-UI Classic for Windows x64

Verify the ZIP against its .sha256 file and extract the whole x-ui folder.
Keep inbound network access blocked during setup. Run PowerShell from the
extracted folder. On a NEW database, set both credentials before starting:

    $env:XUI_INIT_USERNAME = Read-Host "Administrator name"
    $env:XUI_INIT_PASSWORD = [System.Net.NetworkCredential]::new("", (Read-Host "Password" -AsSecureString)).Password
    try { .\x-ui.exe } finally { Remove-Item Env:XUI_INIT_USERNAME, Env:XUI_INIT_PASSWORD }

Keep the process running. Open http://127.0.0.1:2053/ on this computer.
The server may listen on external interfaces. Configure TLS and restrict
firewall access before allowing remote administration.

WARNING: With neither variable set, a fresh database uses admin/admin.
Change both immediately. These variables do not reset existing accounts.
After initial setup use .\x-ui.exe without the variables.

Back up your database before updating. Keep backups private.
The Linux Bash menu, systemd, OpenRC and Fail2ban are unavailable on Windows.
This archive does not bundle an OpenSSL installer.
