#########
# au2mator PS Services
# Type: PowerShell Question
#
# Title: AZURE - GetMyVMs
#
# v 1.0 Initial Release
# v 2.0 Migrated to Code Template V 2.0 (a2m_ variables, KeyVault/Stored/Other authentication, log levels, multi language messages)
#
# Last Update: 07.12.2026
# Code Template V 2.0
#
# Github: https://github.com/au2mator/AZURE-Start-VM
#################

#region InputParamaters
param ($au2matorhook)
$jsondata = $au2matorhook | ConvertFrom-Json
#endregion InputParamaters

#region BasicVariables
#region BasicVariables_LogSettings
[string]$a2m_LogPath = "C:\_SCOworkingDir\TFS\PS-Services\AZURE - Start a VM\LOGS"
[string]$a2m_LogfileName = "Question-GetMyVMs"
[string]$a2m_LogLocation = "Local"
[string]$a2m_LogLevel = "DEBUG"
[int]$a2m_LogDeleteAfterDays = 30
#endregion BasicVariables_LogSettings

[string]$a2m_FallbackLanguage = "EN"

#region BasicVariables_Authentication
# https://click.au2mator.com/PSCreds/?utm_source=github&utm_medium=social&utm_campaign=PS_Template&utm_content=PS1
[string]$a2m_Authentication = "Stored" #KeyVault, Stored, Other
if ($a2m_Authentication -eq "KeyVault") {
    $global:a2m_AZKeyVaultResponse = $null
    [string]$a2m_AZKeyVaultName = "AA-Prod-au2matorInternal" #your KeyVault Name
    [string]$a2m_AZKeyVaultEnvironment = "Hybrid" #Hybrid, Cloud
    [string]$a2m_AZKeyVaultEnvironmentHybrid = "AzureVM" #AzureArc, AzureVM
}
if ($a2m_Authentication -eq "Stored") {
    [string]$a2m_CredentialStorePath = "C:\_SCOworkingDir\TFS\PS-Services\CredentialStore"
}
#endregion BasicVariables_Authentication
#endregion BasicVariables


#region Functions
function Write-au2matorLog {
    [CmdletBinding()]
    param (
        [ValidateSet('DEBUG', 'INFO', 'WARNING', 'ERROR')]
        [string]$Type,
        [string]$Text
    )
    if ($a2m_LogLevel -eq "DEBUG" -and ($Type -eq "DEBUG" -or $Type -eq "INFO" -or $Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "INFO" -and ($Type -eq "INFO" -or $Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "WARNING" -and ($Type -eq "WARNING" -or $Type -eq "ERROR")) { $Logging = $true }
    elseif ($a2m_LogLevel -eq "ERROR" -and $Type -eq "ERROR") { $Logging = $true }
    else { $Logging = $false }

    if ($Logging) {
        if ($a2m_LogLocation -eq "Local" -or $a2m_LogLocation -eq "Hybrid") {
            if (!(Test-Path -Path $a2m_LogPath)) { try { $null = New-Item -Path $a2m_LogPath -ItemType Directory } catch { } }
            [string]$logFile = '{0}\{1}_{2}.log' -f $a2m_LogPath, $(Get-Date -Format 'yyyyMMdd'), $a2m_LogfileName
            Out-File -FilePath $logFile -Append -InputObject ('{0}: <{1}> {2}' -f $(Get-Date -Format dd.MM.yyyy-HH:mm:ss), $Type, $Text) -Encoding utf8
        }
        if ($a2m_LogLocation -eq "Hybrid" -or $a2m_LogLocation -eq "Azure") {
            $logEntry = '{0}: <{1}> {2}' -f $(Get-Date -Format yyyyMMdd_HHmmss), $Type, $Text
            switch ($Type) {
                INFO { Write-Verbose $logEntry }; WARNING { Write-Warning $logEntry }
                ERROR { Write-Error $logEntry }; DEBUG { Write-Verbose $logEntry }
                Default { Write-Verbose $logEntry }
            }
        }
    }
}

function Get-AZKeyVaultSecret {
    param ([string]$SecretName)
    $ResourceURL = "https://vault.azure.net/&api-version=2021-02-01"
    if ($null -eq $global:a2m_AZKeyVaultResponse) {
        if ($a2m_AZKeyVaultEnvironment -eq "Hybrid") {
            if ($a2m_AZKeyVaultEnvironmentHybrid -eq "AzureArc") {
                $endpoint = "http://localhost:40342/metadata/identity/oauth2/token?resource=$ResourceURL"
                try { Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True' } -UseBasicParsing }
                catch { $wwwAuthHeader = $_.Exception.Response.Headers["WWW-Authenticate"] }
                if ($wwwAuthHeader -match "Basic realm=.+") { $secretFile = ($wwwAuthHeader -split "Basic realm=")[1] }
                $secret = cat -Raw $secretFile
                $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True'; Authorization = "Basic $secret" } -UseBasicParsing).RawContentStream.ToArray()) | ConvertFrom-Json
            }
            elseif ($a2m_AZKeyVaultEnvironmentHybrid -eq "AzureVM") {
                $endpoint = "http://169.254.169.254/metadata/identity/oauth2/token?resource=$ResourceURL"
                $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -Method GET -Uri $endpoint -Headers @{Metadata = 'True' } -UseBasicParsing).RawContentStream.ToArray()) | ConvertFrom-Json
            }
        }
        else {
            $global:a2m_AZKeyVaultResponse = [System.Text.Encoding]::Default.GetString((Invoke-WebRequest -UseBasicParsing -Uri "$($env:IDENTITY_ENDPOINT)?resource=$resourceURL" -Method 'GET' -Headers @{'X-IDENTITY-HEADER' = "$env:IDENTITY_HEADER"; 'Metadata' = 'True' }).RawContentStream.ToArray()) | ConvertFrom-Json
        }
    }
    $token = $global:a2m_AZKeyVaultResponse.access_token
    $Return = Invoke-RestMethod -Uri "https://$($a2m_AZKeyVaultName).vault.azure.net/secrets/$($SecretName)?api-version=7.4" -Method GET -Headers @{Authorization = "Bearer $($token)" }
    return $return.value
}

Function Get-EndUserText {
    [CmdletBinding()]
    Param(
        [ValidateSet('EN', 'DE', 'HU', 'FR')]
        [string]$Language,
        [ValidateSet('ErrorAzureAuth', 'ErrorGetData')]
        [string]$Key,
        [hashtable]$Placeholders
    )
    Write-au2matorLog -Type DEBUG -Text "Function Get-EndUserText"

    $Phrases_DE = @{
        "ErrorAzureAuth" = "Fehler bei der Authentifizierung mit der Azure REST API. Bitte kontaktieren Sie den Helpdesk."
        "ErrorGetData" = "Fehler beim Abrufen der VMs. Bitte kontaktieren Sie den Helpdesk."
    }
    $Phrases_EN = @{
        "ErrorAzureAuth" = "Authentication error with the Azure REST API. Please contact the helpdesk."
        "ErrorGetData" = "Error retrieving the VMs. Please contact the helpdesk."
    }

    $MailPhrases = Get-Variable "Phrases_$($Language)" -ValueOnly -ErrorAction SilentlyContinue
    if (-not $MailPhrases) { $MailPhrases = $Phrases_EN }
    $f_Text = $MailPhrases[$Key]
    if ($Placeholders) {
        foreach ($placeholder in $Placeholders.GetEnumerator()) {
            $f_Text = $f_Text.replace("{$($placeholder.Key)}", $placeholder.Value)
        }
    }
    return $f_Text
}
#endregion Functions


#region CustomVariables
## Azure REST API credentials
if ($a2m_Authentication -eq "KeyVault") {
    $AzureRestAPI_clientId = Get-AZKeyVaultSecret -SecretName "AzureRestAPI-clientID" #Change with your KeyVault Secret Name
    $AzureRestAPI_clientSecret = Get-AZKeyVaultSecret -SecretName "AzureRestAPI-Clientsecret" #Change with your KeyVault Secret Name
    $AzureRestAPI_tenantID = Get-AZKeyVaultSecret -SecretName "AzureRestAPI-tenantID" #Change with your KeyVault Secret Name
}
if ($a2m_Authentication -eq "Stored") {
    $AzureRestAPICred_File = "AzureRestCreds.xml"
    $AzureRestAPICred = Import-CliXml -Path (Get-ChildItem -Path $a2m_CredentialStorePath -Filter $AzureRestAPICred_File).FullName
    $AzureRestAPI_clientId = $AzureRestAPICred.clientId
    $AzureRestAPI_clientSecret = $AzureRestAPICred.clientSecret
    $AzureRestAPI_tenantID = $AzureRestAPICred.tenantID
}
if ($a2m_Authentication -eq "Other") {
    $AzureRestAPI_clientId = Get-AutomationVariable -Name "AzureRestAPI-clientID" #Change with your Automation Variable
    $AzureRestAPI_clientSecret = Get-AutomationVariable -Name "AzureRestAPI-Clientsecret" #Change with your Automation Variable
    $AzureRestAPI_tenantID = Get-AutomationVariable -Name "AzureRestAPI-tenantID" #Change with your Automation Variable
}
$apiversion = "2022-08-01"

## Question Input (UPN of the requester from the au2mator Hook, the VMs are filtered by the Azure tag 'Owner' = UPN)
$OwnerUPN = $jsondata.Internal.InitiatedByUsers.InitiatedBy_Upn
#endregion CustomVariables


#region Script
Write-au2matorLog -Type INFO -Text "Start Script"
Write-au2matorLog -Type DEBUG -Text "Hook JSON: $au2matorhook"

# Determine language upfront
if ($jsondata.Internal.Language.length -gt 0) { $f_Language = $jsondata.Internal.Language.ToUpper() }
else { $f_Language = $a2m_FallbackLanguage.ToUpper() }

try {
    Write-au2matorLog -Type INFO -Text "Try to connect to Azure Rest API"
    
    $param = @{
        Uri    = "https://login.microsoftonline.com/$AzureRestAPI_tenantID/oauth2/token?api-version=$apiversion";
        Method = 'Post';
        Body   = @{ 
            grant_type    = 'client_credentials'; 
            resource      = 'https://management.core.windows.net/'; 
            client_id     = $AzureRestAPI_clientId; 
            client_secret = $AzureRestAPI_clientSecret
        }
    }
      
    $result = Invoke-RestMethod @param
    $token = $result.access_token
          
      
    $headers = @{
        "Authorization" = "Bearer $($token)"
        "Content-type"  = "application/json"
    }
    
    try {
        Write-au2matorLog -Type INFO -Text "Get Owner UPN"
        #UPN of the requester comes from the au2mator Hook (no Active Directory lookup needed)
        Write-au2matorLog -Type INFO -Text "UPN: $OwnerUPN "

        Write-au2matorLog -Type INFO -Text "Try to get all Subscriptions"
        $URL = "https://management.azure.com/subscriptions?api-version=2022-09-01"
        $Subs = Invoke-RestMethod -Method GET -URI $URL -headers $headers 
        

        Write-au2matorLog -Type INFO -Text "found that amount of Subscriptions: $($Subs.value.count)"

        $VMList = @()
        foreach ($s in $Subs.value) {
            Write-au2matorLog -Type INFO -Text "Work with Subscription: $($S.displayName)"

            Write-au2matorLog -Type INFO -Text "Get VMs for Owner"
            $URL = "https://management.azure.com/subscriptions/$($S.SubscriptionID)/resources?`$filter=tagname eq 'Owner' and tagvalue eq '$($OwnerUPN)'&api-version=2022-09-01"

            $VMfromSub = Invoke-RestMethod -Method GET -URI $URL -headers $headers 
            foreach ($V in $VMfromSub.value) {
                $URL = "https://management.azure.com$($V.id)/instanceView?api-version=2022-08-01"
                $IView = Invoke-RestMethod -Method GET -URI $URL -headers $headers
                if (($IView.statuses | Where-Object -Property code -Value "PowerState*" -like).displayStatus -ne "VM running") {
                    $PSObject = New-Object -TypeName PSObject                    
                    $PSObject | Add-Member -MemberType NoteProperty -Name Name -Value "<b>$($V.Name)</b>"
                    $PSObject | Add-Member -MemberType NoteProperty -Name Status -Value $(($IView.statuses | Where-Object -Property code -Value "PowerState*" -like).displayStatus)
                    $VMList += $PSObject
                }
            }
        }
    }
    catch {
        Write-au2matorLog -Type ERROR -Text "Error to get VMs"
        Write-au2matorLog -Type ERROR -Text $Error
        $VMList = Get-EndUserText -Language $f_Language -Key "ErrorGetData"
    }
}
catch {
    Write-au2matorLog -Type ERROR -Text "Failed to connect to Azure Rest API"
    Write-au2matorLog -Type ERROR -Text $Error
    $VMList = Get-EndUserText -Language $f_Language -Key "ErrorAzureAuth"
}
#endregion Script

#region Cleanup
if ($a2m_LogLocation -eq "Hybrid" -or $a2m_LogLocation -eq "Local") {
    $limit = (Get-Date).AddDays(-$a2m_LogDeleteAfterDays)
    Get-ChildItem -Path $a2m_LogPath -Filter "*$a2m_LogfileName.log" -ErrorAction SilentlyContinue | Where-Object { !$_.PSIsContainer -and $_.CreationTime -lt $limit } | Remove-Item -Force -ErrorAction SilentlyContinue
}
#endregion Cleanup

return $VMList