# Enlarges the WixUI error and message dialog (ErrorDlg) in a built MSI.
# WixUI's dialog is 270x105 with room for about five lines, which trims the
# "add users to SecureVNC Users" message. WixUI does not allow redefining the
# dialog, so the MSI's Dialog and Control tables are updated after linking.
param([Parameter(Mandatory = $true)][string]$Msi)
$ErrorActionPreference = 'Stop'

$installer = New-Object -ComObject WindowsInstaller.Installer
$db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Msi, 1))

function Invoke-Sql([string]$sql) {
  $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @($sql))
  $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
  $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
}

Invoke-Sql "UPDATE Dialog SET Width=340, Height=175 WHERE Dialog='ErrorDlg'"
Invoke-Sql "UPDATE Control SET Width=277, Height=125 WHERE Dialog_='ErrorDlg' AND Control='ErrorText'"
foreach ($button in 'A', 'C', 'I', 'N', 'O', 'R', 'Y') {
  Invoke-Sql "UPDATE Control SET X=142, Y=150 WHERE Dialog_='ErrorDlg' AND Control='$button'"
}
$db.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $db, $null) | Out-Null
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
Write-Host "Enlarged ErrorDlg in $Msi"
