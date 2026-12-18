// Regras próprias do EZguard.
// Tag `ezguard_kill` = detecção confiável: o EZguard pode bloquear e mandar pra quarentena sozinho.
// Sem essa tag a regra só gera um aviso.

rule EICAR_Test_File : ezguard_kill
{
    meta:
        description = "Arquivo de teste padrão de antivírus (inofensivo)"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Download_Exec
{
    meta:
        description = "Script que baixa algo da internet e executa na hora"
    strings:
        $a1 = "DownloadString(" nocase
        $a2 = "DownloadFile(" nocase
        $a3 = "Invoke-WebRequest" nocase
        $a4 = "iwr " nocase
        $b1 = "Invoke-Expression" nocase
        $b2 = "IEX(" nocase
        $b3 = "IEX (" nocase
        $b4 = "Start-Process" nocase
    condition:
        filesize < 2MB and any of ($a*) and any of ($b*)
}

rule Suspicious_Encoded_PowerShell
{
    meta:
        description = "Comando PowerShell escondido em Base64"
    strings:
        $p = "powershell" nocase
        $e1 = " -enc " nocase
        $e2 = " -encodedcommand " nocase
        $e3 = " -e JAB" nocase
        $h = "-w hidden" nocase
    condition:
        filesize < 2MB and $p and (any of ($e*)) and $h
}

rule Suspicious_Discord_Token_Stealer
{
    meta:
        description = "Procura tokens do Discord e manda pra um webhook (ladrão de conta)"
    strings:
        $t1 = "discord\\Local Storage\\leveldb" nocase
        $t2 = "discordcanary" nocase
        $w = "discord.com/api/webhooks/" nocase
    condition:
        $w and any of ($t*)
}

rule Suspicious_Browser_Credential_Stealer
{
    meta:
        description = "Lê senhas e cookies salvos de vários navegadores"
    strings:
        $c1 = "\\Google\\Chrome\\User Data" nocase
        $c2 = "\\Microsoft\\Edge\\User Data" nocase
        $c3 = "\\BraveSoftware\\Brave-Browser\\User Data" nocase
        $c4 = "\\Opera Software\\Opera GX Stable" nocase
        $f1 = "Login Data" nocase
        $f2 = "Local State" nocase
        $k = "encrypted_key" nocase
    condition:
        filesize < 30MB and 3 of ($c*) and all of ($f*) and $k
}
