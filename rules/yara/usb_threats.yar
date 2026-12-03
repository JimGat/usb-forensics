/*
  Starter YARA rules for USB media triage. Add your own / community rule sets
  (e.g. signature-base, YARA-Forge) into this directory; analyze_image.py runs
  every *.yar / *.yara file found here.
*/

rule USB_DuckyScript_Payload
{
    meta:
        description = "DuckyScript / Bash Bunny / O.MG style keystroke-injection payload text"
    strings:
        $a1 = "ATTACKMODE" ascii
        $a2 = "DUCKY_LANG" ascii
        $a3 = "QUACK STRING" ascii
        $s1 = /\nDELAY [0-9]{2,5}\r?\n/ ascii
        $s2 = /\nSTRING [^\r\n]{3,}/ ascii
        $s3 = /\n(GUI|WINDOWS) r\r?\n/ ascii
        $s4 = /\nENTER\r?\n/ ascii
    condition:
        filesize < 2MB and (any of ($a*) or 3 of ($s*))
}

rule USB_Autorun_Exec
{
    meta:
        description = "autorun.inf that launches a program"
    strings:
        $h = "[autorun]" nocase
        $o = /\n\s*(open|shellexecute|shell\\[^=]{1,40}\\command)\s*=/ nocase
    condition:
        filesize < 64KB and $h and $o
}

rule USB_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download-and-execute cradle (ASCII or UTF-16)"
    strings:
        $p = "powershell" nocase ascii wide
        $d1 = "DownloadString" nocase ascii wide
        $d2 = "DownloadFile" nocase ascii wide
        $d3 = "Invoke-WebRequest" nocase ascii wide
        $d4 = /\biwr\b/ nocase ascii wide
        $x1 = /\biex\b/ nocase ascii wide
        $x2 = "Invoke-Expression" nocase ascii wide
        $e = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
    condition:
        $p and ((any of ($d*) and any of ($x*)) or $e)
}

rule USB_LNK_LOLBin
{
    meta:
        description = "Windows shortcut invoking a script host / LOLBin"
    strings:
        $lnk = { 4C 00 00 00 01 14 02 00 }
        $b1 = "powershell" nocase wide ascii
        $b2 = "cmd.exe" nocase wide ascii
        $b3 = "mshta" nocase wide ascii
        $b4 = "wscript" nocase wide ascii
        $b5 = "cscript" nocase wide ascii
        $b6 = "rundll32" nocase wide ascii
        $b7 = "regsvr32" nocase wide ascii
        $b8 = "conhost" nocase wide ascii
    condition:
        $lnk at 0 and any of ($b*)
}

rule USB_UNC_Icon_NTLM_Leak
{
    meta:
        description = "desktop.ini / .scf / .url with UNC icon path (NTLM hash leak on folder browse)"
    strings:
        $i = /IconFile\s*=\s*\\\\[A-Za-z0-9.\-]+\\/ nocase
        $r = /IconResource\s*=\s*\\\\[A-Za-z0-9.\-]+\\/ nocase
    condition:
        filesize < 64KB and any of them
}

rule USB_Embedded_PE_In_NonPE
{
    meta:
        description = "Windows PE stub embedded somewhere other than offset 0"
    strings:
        $dos = "This program cannot be run in DOS mode" ascii
    condition:
        uint16(0) != 0x5A4D and $dos
}
