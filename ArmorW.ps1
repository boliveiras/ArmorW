<#
.SYNOPSIS
    ArmorW: hardening customizado para Windows, com base no CIS, por nível de impacto, com backup e volta.
    Customized Windows hardening, based on CIS, by impact level, with backup and rollback.

.DESCRIPTION
    EM HOMOLOGAÇÃO: este script ainda está em testes. O uso em produção não foi validado.

    Sem parâmetros, abre o modo interativo: você escolhe a ação, o nível e, ao aplicar, quais controles.
    Com parâmetros, roda direto e sai. As mensagens saem em português ou inglês, conforme o Windows.

    Impacto é o risco de quebrar algo ao aplicar, não a gravidade da falha. Comece pelo Baixo, use a
    máquina por alguns dias e só então suba um nível.

    A ordem é Check, Analyze, Apply e, se precisar, Restore:
      Check    mede a adesão e salva o backup da máquina como está.
      Analyze  mostra o que mudaria e o que pode quebrar. Não muda nada.
      Apply    aplica. Não cria backup: usa o do Check. Se não houver um, salva antes de mudar.
      Restore  volta a máquina para o Check escolhido.

    Para aplicar em camadas (Baixo, depois Médio), rode um Check antes de cada nível, já com a máquina
    reiniciada. Sem ele, o Restore desfaz os dois níveis juntos.

    Tudo fica em C:\Temp\Hardening. O relatório é um Excel por dia, <máquina>-DD-MM-AAAA.xlsx, que cresce a cada
    execução: hora, o que foi feito e como a adesão mudou. O motivo de cada erro fica em execution.log (RFC 5424).

    AVISO: aplicar estes controles sem os devidos testes é por conta e risco de quem executa. Os autores e
    colaboradores não se responsabilizam por nenhum problema causado pela aplicação.

    ENGLISH: UNDER TESTING, not validated for production use yet. Run it without parameters for the interactive
    mode, or use -Action Check, Analyze, Apply or Restore, in this order. Check measures compliance and saves the
    backup, Analyze shows what would change and what may break, Apply changes the machine, and Restore goes back to
    a Check. To be able to undo a single level, run Check before applying each one. Impact is the risk of breaking
    something when a control is applied. There is one Excel report per day, <machine>-DD-MM-YYYY.xlsx, and
    execution.log keeps the reason of each error. Applying these controls without proper testing is at the sole
    risk of whoever runs them; the authors and contributors are not liable for any problem.

.PARAMETER Action
    Menu (padrão, o modo interativo), Check (verificar e salvar o backup), Analyze (analisar), Apply (aplicar) ou
    Restore (restaurar). O Analyze só lê: mostra o valor atual e o novo de cada controle, procura nesta máquina
    quem depende do que ele muda e sugere o que pôr em -Exclude.
.PARAMETER Level
    Low (baixo), Medium (médio), High (alto), Critical (crítico). Aceita mais de um, separados por vírgula.
.PARAMETER Full
    Todos os níveis de uma vez, inclusive o Crítico. O impacto pode ser muito grande.
.PARAMETER Control
    Só estes controles, pelo número (ex.: 18.4.2,18.4.3,P.1.1).
.PARAMETER Exclude
    Não aplica estes controles.
.PARAMETER ExportGpo
    Com Analyze ou Apply: gera também um XML com os controles escolhidos, para servir de guia na criação de uma GPO.
.PARAMETER Days
    Quantos dias de log o Analyze olha. Padrão: 7. Use 35 para alcançar um fechamento de mês.
.PARAMETER Role
    Auto (padrão) escolhe os controles pela versão exata do Windows e para se não houver. Para escolher
    por sua conta: DC2019 (controlador de domínio), MS2012, MS2016, MS2019, MS2022 (servidor membro) ou W11.
.PARAMETER Backup
    Para qual backup voltar: o nome da pasta (ex.: 20261228-213000), ou "latest", o Check anterior ao último Apply.
.PARAMETER BackupPath
    Onde guardar backups, relatórios e registro. Padrão: C:\Temp\Hardening.
.PARAMETER AdministratorName
    Novo nome da conta Administrador local.
.PARAMETER GuestName
    Novo nome da conta Convidado local.
.PARAMETER LegalNoticeTitle
    Título do aviso mostrado antes do logon.
.PARAMETER LegalNoticeText
    Texto do aviso mostrado antes do logon.
.PARAMETER Yes
    Não pergunta nada. Ao usar, você aceita o aviso acima. Se houver controle crítico na seleção, exige
    também -AcceptRisk.
.PARAMETER AcceptRisk
    Declara que você leu o aviso de risco. Obrigatório para aplicar Full ou Crítico sem perguntas.
.PARAMETER Silent
    Para ManageEngine, Ansible e afins: igual a -Yes, e escreve só uma linha de JSON no fim.
.PARAMETER Language
    Auto (padrão): português se o Windows estiver em português, inglês em qualquer outro. Para escolher: pt-BR ou en-US.

.EXAMPLE
    .\ArmorW.ps1
.EXAMPLE
    .\ArmorW.ps1 -Action Check
.EXAMPLE
    .\ArmorW.ps1 -Action Analyze -Level Low,Medium -Exclude 9.1.4 -ExportGpo
.EXAMPLE
    .\ArmorW.ps1 -Action Apply -Level Low -Exclude 9.1.4 -Yes
.EXAMPLE
    .\ArmorW.ps1 -Action Apply -Full -AcceptRisk -Silent
.EXAMPLE
    .\ArmorW.ps1 -Action Restore -Backup latest

.NOTES
    SPDX-License-Identifier: MIT
    Windows PowerShell 5.1 e PowerShell 7, inclusive em Constrained Language Mode: só cmdlets,
    tipos básicos e reg/secedit/auditpol/icacls. Nada de Add-Type, .NET direto ou [pscustomobject].
    Segurança: tier 1 (script local). Rede, banco e autenticação: N/A, o script não usa.
    Saída: 0 certo, 1 algum controle falhou, 2 falta requisito ou parâmetro inválido.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Menu', 'Check', 'Analyze', 'Apply', 'Restore')]
    [string]$Action = 'Menu',
    [string[]]$Level = @(),
    [switch]$Full,
    [string[]]$Control = @(),
    [string[]]$Exclude = @(),
    [ValidateSet('Auto', 'DC2019', 'MS2012', 'MS2016', 'MS2019', 'MS2022', 'W11')]
    [string]$Role = 'Auto',
    [string]$Backup = '',
    [string]$BackupPath = 'C:\Temp\Hardening',
    [string]$AdministratorName = '',
    [string]$GuestName = '',
    [string]$LegalNoticeTitle = '',
    [string]$LegalNoticeText = '',
    [ValidateRange(1, 365)]
    [int]$Days = 7,
    [ValidateSet('Auto', 'pt-BR', 'en-US')]
    [string]$Language = 'Auto',
    [switch]$ExportGpo,
    [switch]$Yes,
    [switch]$AcceptRisk,
    [switch]$Silent,
    # Texto solto cai aqui e o script recusa. Sem isto e sem PositionalBinding = $false, em
    # "-Exclude 2.2.5, 2.2.2" (com espaço) o 2.2.2 virava -Control: aplicaria só ele, o contrário do pedido.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Unknown = @()
)

# Copiado sem a marca de UTF-8, o PowerShell 5.1 lê cada acento como dois caracteres. O script percebe e se relê
# do jeito certo. O caminho fica guardado porque, relido, ele deixa de saber em que arquivo está.
if ($PSCommandPath) { $script:Arquivo = $PSCommandPath }
if ('ã'.Length -ne 1 -and -not (Test-Path -Path 'variable:script:Relido')) {
    $script:Relido = $true
    & ([scriptblock]::Create((Get-Content -LiteralPath $PSCommandPath -Raw -Encoding UTF8))) @PSBoundParameters
    exit $LASTEXITCODE
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Versao = '0.14.2'

# Português no Windows em português, inglês em qualquer outro; -Language escolhe na mão.
$script:Ingles = if ($Language -eq 'Auto') { $PSUICulture -notlike 'pt*' } else { $Language -eq 'en-US' }

# As duas versões de cada mensagem ficam lado a lado. Texto que chama alguma função usa
# $(if ($script:Ingles) { "en" } else { "pt" }), para só uma das versões ser montada.
function Select-Texto {
    param([string]$Portugues, [string]$Outro)
    if ($script:Ingles) { return $Outro }
    return $Portugues
}

$script:Perfis = [ordered]@{
    w11 = 'Windows 11'; dc2019 = (Select-Texto 'Windows Server 2019, controlador de domínio' 'Windows Server 2019, domain controller'); ms2022 = (Select-Texto 'Windows Server 2022, servidor membro' 'Windows Server 2022, member server')
    ms2019 = (Select-Texto 'Windows Server 2019, servidor membro' 'Windows Server 2019, member server'); ms2016 = (Select-Texto 'Windows Server 2016, servidor membro' 'Windows Server 2016, member server'); ms2012 = (Select-Texto 'Windows Server 2012 R2, servidor membro' 'Windows Server 2012 R2, member server')
}
$script:Niveis = @('baixo', 'medio', 'alto', 'critico')
# Por dentro o nível é em português; nos parâmetros e nos comandos prontos, em inglês
$script:NiveisIngles = @{ baixo = 'Low'; medio = 'Medium'; alto = 'High'; critico = 'Critical' }
# Situação, resultado e parecer são comparados em português no código inteiro; a tradução é só ao mostrar
$script:NomesIngles = @{
    baixo = 'low'; medio = 'medium'; alto = 'high'; critico = 'critical'; todos = 'all'; RESUMO = 'SUMMARY'
    'Aplicado' = 'Applied'; 'Restaurado' = 'Restored'; 'Já conforme' = 'Already compliant'; 'Execuções' = 'Runs'; 'Mudanças' = 'Changes'; 'Análise' = 'Analysis'; 'Controles' = 'Controls'; 'Não aplicado' = 'Not applied'; 'Falhou' = 'Failed'
    'Não se aplica' = 'Not applicable'; 'Conferir à mão' = 'Check manually'; 'Corrigir à mão' = 'Fix manually'
    'Falta parâmetro' = 'Missing parameter'; 'Só por GPO' = 'GPO only'; 'Erro de leitura' = 'Read error'
    'Uso observado' = 'Usage found'; 'Confirmar antes' = 'Confirm first'; 'Não verificado' = 'Not checked'; 'Nenhum sinal' = 'No sign of use'
    'Sem verificação automática' = 'No automatic check'; 'Sem risco conhecido' = 'No known risk'
    'deve quebrar' = 'likely to break'; 'confirme antes' = 'confirm first'
}
function Get-Nome {
    param([string]$Codigo)
    if ($script:Ingles -and $script:NomesIngles.ContainsKey($Codigo)) { return $script:NomesIngles[$Codigo] }
    return $Codigo
}
$script:NomesAcao = @{ check = 'Check'; analyze = 'Analyze'; apply = 'Apply'; restore = 'Restore' }
$script:Cores = @{ baixo = 'Green'; medio = 'Yellow'; alto = 'DarkYellow'; critico = 'Red' }
$script:TiposValor = @{
    REG_DWORD = 'DWord'; REG_QWORD = 'QWord'; REG_SZ = 'String'
    REG_EXPAND_SZ = 'ExpandString'; REG_MULTI_SZ = 'MultiString'; REG_BINARY = 'Binary'
}
$script:ExecutionLog = $null
$script:LogFalhou = $false
$script:UltimoErro = ''
$script:Gravidades = @{ erro = 3; aviso = 4; marco = 5; info = 6 }
$script:CacheChave = @{}
$script:Mensagens = @()
$script:Saida = [ordered]@{}
$script:Contexto = $null
$script:Nota = ''
$script:Interativo = $false
$script:Cancelado = $false
# O que a última análise apontou, por número: aparece ao lado do controle na hora de escolher
$script:Apontados = @{}
$script:Aviso = @(
    (Select-Texto 'EM HOMOLOGAÇÃO: este script ainda está em testes, e o uso em produção não foi validado.' 'UNDER TESTING: this script is still being validated and is not approved for production use.')
    (Select-Texto 'AVISO: aplicar estes controles sem os devidos testes é por conta e risco de quem executa.' 'WARNING: applying these controls without proper testing is at the sole risk of whoever runs them.')
    (Select-Texto 'Teste antes em uma máquina de homologação e tenha um backup completo ou snapshot.' 'Test on a staging machine first and keep a full backup or a snapshot.')
    (Select-Texto 'Os autores e colaboradores do ArmorW não se responsabilizam por nenhum problema causado pela aplicação,' 'The ArmorW authors and contributors are not liable for any problem caused by applying them,')
    (Select-Texto 'como falha, parada de serviço, perda de acesso ou perda de dados.' 'such as failures, stopped services, loss of access or loss of data.')
)

# --- apoio ----------------------------------------------------------------------------------

# Programas nativos escrevem em stderr sem ter falhado; aqui isso não pode virar exceção.
function Invoke-Nativo {
    param([string]$Programa, [string[]]$Argumentos)
    $ErrorActionPreference = 'Continue'
    $saida = @(& $Programa @Argumentos 2>&1 | ForEach-Object { "$_" })
    return @{ Codigo = $LASTEXITCODE; Saida = $saida }
}

# Em modo silencioso nada vai para a tela; só os erros seguem na linha de JSON do fim.
function Write-Tela {
    param([string]$Texto = '', [string]$ForegroundColor = '', [switch]$Erro)
    if ($Silent) {
        if ($Erro) { $script:Mensagens += $Texto.Trim() }
        return
    }
    if ($Erro) { $ForegroundColor = 'Red' }
    if ($ForegroundColor) { Write-Host $Texto -ForegroundColor $ForegroundColor } else { Write-Host $Texto }
}

function Show-Aviso {
    Write-Tela ''
    foreach ($linha in $script:Aviso) { Write-Tela "  $linha" -ForegroundColor Yellow }
}

# Só ASCII: o console que a ferramenta remota lê pode estar em qualquer página de código.
function ConvertTo-JsonAscii {
    param($Objeto)
    $partes = foreach ($c in ($Objeto | ConvertTo-Json -Compress -Depth 4).ToCharArray()) {
        if ([int]$c -gt 126) { '\u{0:x4}' -f [int]$c } else { "$c" }
    }
    return $partes -join ''
}

# --- execution.log ---
# Uma linha por acontecimento, no formato do syslog (RFC 5424), que qualquer SIEM lê:
#   <PRI>1 DATA MÁQUINA ArmorW PID EVENTO [armor@32473 campo="valor" ...] texto
# 32473 é o número que o RFC 5612 reserva para exemplos. Se a sua empresa tem um no IANA, troque aqui.

# Quebra de linha no meio do valor viraria um registro falso.
function Format-TextoLog {
    param([string]$Texto, [switch]$Campo)
    $limpo = $Texto -replace '\p{Cc}+', ' '
    if ($limpo.Length -gt 1000) { $limpo = $limpo.Substring(0, 1000) + '...' }
    if ($Campo) { $limpo = $limpo -replace '(["\\\]])', '\$1' }
    return $limpo
}

function Format-Log {
    param([string]$Evento, [string]$Gravidade, [string]$Texto, $Campos)
    $dados = "mode=""$($script:Saida.acao)"""
    foreach ($nome in $Campos.Keys) {
        $valor = "$($Campos[$nome])"
        if ($Campos[$nome] -is [bool]) { $valor = $valor.ToLower() }
        $dados += " $nome=""$(Format-TextoLog $valor -Campo)"""
    }
    $quando = (Get-Date).ToString('o') -replace '(\.\d{3})\d+', '$1'
    return "<$(128 + $script:Gravidades[$Gravidade])>1 $quando $env:COMPUTERNAME ArmorW $PID $Evento [armor@32473 $dados] $(Format-TextoLog $Texto)"
}

# Falha ao registrar não pode parar uma aplicação no meio: avisa uma vez e segue.
function Write-Registro {
    param([string]$Evento, [string]$Gravidade, [string]$Texto, $Campos = @{})
    if (-not $script:ExecutionLog) { return }
    $linha = Format-Log $Evento $Gravidade $Texto $Campos
    # Out-File, e não Add-Content: no 5.1 o Add-Content não grava enquanto um coletor está lendo o arquivo.
    # Se outro programa travar a escrita, insiste um pouco, mas só na primeira falha.
    foreach ($espera in $(if ($script:LogFalhou) { 0 } else { 100, 100, 200, 400, 0 })) {
        try { Out-File -LiteralPath $script:ExecutionLog -InputObject $linha -Append -Encoding UTF8; return }
        catch { Start-Sleep -Milliseconds $espera }
    }
    if (-not $script:LogFalhou) { Write-Tela (Select-Texto "Não consegui escrever em $script:ExecutionLog. A execução segue, mas o registro ficará incompleto." "Could not write to $script:ExecutionLog. The run goes on, but the log will be incomplete.") -Erro }
    $script:LogFalhou = $true
}

# --- erros ---
# Todo erro sai com um código fixo, o motivo e o que fazer: na tela, no execution.log e no JSON do -Silent.
# O código não muda com o idioma: serve para busca e para alerta no SIEM.

# Para o que está sendo feito. Quem chamou decide se registra e segue ou se encerra.
function Exit-ComErro {
    param([string]$Codigo, [string]$Motivo, [string]$Solucao)
    Write-Error -Message $Motivo -ErrorId $Codigo -RecommendedAction $Solucao -ErrorAction Stop
}

# Do erro do PowerShell para algo que se entende: código, motivo, o que fazer, onde foi e o texto original.
function Get-CausaErro {
    param($Erro)
    $texto = "$($Erro.Exception.Message)".Trim()
    $onde = ''
    # Cada linha é "at Funcao, arquivo: line 12", com as palavras no idioma do Windows
    foreach ($linha in "$($Erro.ScriptStackTrace)" -split '\r?\n') {
        if ($linha -match '^\S+ ([\w-]+), .*\D(\d+)\s*$' -and $Matches[1] -notin 'Exit-ComErro', 'Invoke-Nativo') { $onde = "$($Matches[1]):$($Matches[2])"; break }
    }
    if ($Erro.ErrorDetails -and $Erro.ErrorDetails.RecommendedAction) {
        return @{ Codigo = "$($Erro.FullyQualifiedErrorId)" -replace ',.*$'; Motivo = $texto; Solucao = $Erro.ErrorDetails.RecommendedAction; Onde = $onde; Detalhe = '' }
    }
    $numero = $Erro.Exception.HResult
    $tipo = "$($Erro.CategoryInfo.Category) $($Erro.CategoryInfo.Reason)"
    # -2147024784: disco cheio. -2147024864 e -2147024863: arquivo em uso. -2147024713: idem, quando o
    # Move-Item -Force não consegue tirar o antigo do lugar
    $codigo, $motivo, $solucao = if ($numero -eq -2147024784) {
        'DISK_FULL', (Select-Texto 'O disco está cheio.' 'The disk is full.'), (Select-Texto 'Libere espaço, ou use -BackupPath em outro disco, e rode de novo.' 'Free up space, or use -BackupPath on another disk, and run it again.')
    }
    elseif ($numero -in -2147024864, -2147024863, -2147024713) {
        'FILE_IN_USE', (Select-Texto 'Outro programa está com o arquivo aberto.' 'Another program has the file open.'), (Select-Texto 'Feche o Excel ou o programa que está usando o arquivo e rode de novo.' 'Close Excel or the program using the file and run it again.')
    }
    elseif ($tipo -match 'PermissionDenied|SecurityError|UnauthorizedAccess|SecurityException') {
        'ACCESS_DENIED', (Select-Texto 'O Windows negou o acesso.' 'Windows denied access.'),
        (Select-Texto 'O item está protegido mesmo para administrador. Veja se o antivírus, a Proteção contra Adulteração do Defender ou uma GPO cuida dele.' 'The item is protected even from administrators. Check whether the antivirus, Defender Tamper Protection or a GPO manages it.')
    }
    elseif ($tipo -match 'CommandNotFound|ApplicationFailed') {
        'PROGRAM_BLOCKED', (Select-Texto 'Um programa do Windows não existe aqui ou não pôde abrir.' 'A Windows program does not exist here or could not start.'), (Select-Texto 'Veja no detalhe qual é o programa e libere-o no antivírus, no AppLocker ou no WDAC.' 'See which program it is in the detail and allow it in the antivirus, AppLocker or WDAC.')
    }
    elseif ($tipo -match 'ObjectNotFound|ItemNotFound') {
        'NOT_FOUND', (Select-Texto 'Um item esperado não existe nesta máquina.' 'An expected item does not exist on this machine.'), (Select-Texto 'Veja no detalhe qual é o item. Se o recurso não é usado aqui, deixe o controle de fora com -Exclude.' 'See which item it is in the detail. If the feature is not used here, leave the control out with -Exclude.')
    }
    else {
        'UNEXPECTED', (Select-Texto 'Erro que o ArmorW não esperava.' 'An error ArmorW did not expect.'), (Select-Texto 'Rode de novo. Se repetir, abra uma issue no projeto com esta linha do execution.log, sem o nome da máquina.' 'Run it again. If it repeats, open an issue in the project with this execution.log line, without the machine name.')
    }
    return @{ Codigo = $codigo; Motivo = $motivo; Solucao = $solucao; Onde = $onde; Detalhe = $texto }
}

function Write-Erro {
    param($Causa, [string]$Evento = 'ERROR', [string]$Titulo = '', $Campos = @{})
    $motivo = "$(if ($Titulo) { "${Titulo}: " })$($Causa.Motivo)$(if ($Causa.Detalhe) { " ($($Causa.Detalhe))" })"
    $script:UltimoErro = $Causa.Codigo
    if ($Silent) { $script:Mensagens += "$($Causa.Codigo): $motivo $($Causa.Solucao)" }
    else {
        Write-Tela "  [$(Select-Texto 'ERRO' 'ERROR')] $($Causa.Codigo): $motivo" -ForegroundColor Red
        Write-Tela "         $(Select-Texto 'O que fazer' 'What to do'): $($Causa.Solucao)"
    }
    $dados = [ordered]@{ result = 'failure'; error = $Causa.Codigo; reason = $Causa.Motivo; fix = $Causa.Solucao; where = $Causa.Onde; detail = $Causa.Detalhe }
    foreach ($nome in $Campos.Keys) { $dados[$nome] = $Campos[$nome] }
    Write-Registro $Evento 'erro' $motivo $dados
}

# Get-ChildItem, e não Test-Path: ele mostra também um atalho cujo destino não existe.
function Get-LogAtual {
    return Get-ChildItem -LiteralPath $BackupPath -Force | Where-Object { $_.Name -eq 'execution.log' } | Select-Object -First 1
}

# O nome do arquivo é fixo: antes de a pasta ser protegida, alguém poderia ter posto ali um atalho para
# o ArmorW escrever em outro arquivo.
function Test-LogConfiavel {
    param($Item)
    return -not $Item.PSIsContainer -and -not (Test-Atalho $Item.FullName) -and "$($Item.LinkType)" -ne 'HardLink' -and (Test-DonoConfiavel $Item.FullName)
}

function Initialize-Log {
    $arquivo = Join-Path $BackupPath 'execution.log'
    $atual = Get-LogAtual
    if ($atual -and -not (Test-LogConfiavel $atual)) {
        $outro = "execution-recusado-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
        Rename-Item -LiteralPath $arquivo -NewName $outro
        Write-Tela (Select-Texto "O execution.log que estava em $BackupPath não foi criado por um administrador. Guardei como $outro e comecei outro." "The execution.log in $BackupPath was not created by an administrator. It was kept as $outro and a new one was started.") -Erro
        $atual = $null
    }
    # Nasce em ASCII porque o PowerShell 5.1 põe a marca de UTF-8 (BOM) no começo de arquivo novo, e com
    # ela o coletor não reconhece a primeira linha.
    if (-not $atual) { Set-Content -LiteralPath $arquivo -Value (Format-Log 'LOG' 'info' (Select-Texto 'Registro criado' 'Log created') @{ version = $script:Versao }) -Encoding Ascii }
    Clear-Permissao $arquivo -TomarPosse:(-not $atual)
    $script:ExecutionLog = $arquivo
}

# A recusa vem antes de o ArmorW preparar a pasta: só fica registrada se o arquivo já existir.
function Write-Recusa {
    param([string]$Codigo, [string]$Motivo, [string]$Solucao = '', [string]$Onde = '', [string]$Detalhe = '')
    try {
        if (-not $script:ExecutionLog) { $atual = Get-LogAtual; if ($atual -and (Test-LogConfiavel $atual)) { $script:ExecutionLog = $atual.FullName } }
    }
    catch { $script:ExecutionLog = $null }
    Write-Erro @{ Codigo = $Codigo; Motivo = $Motivo; Solucao = $Solucao; Onde = $Onde; Detalhe = $Detalhe } 'REFUSED' -Campos @{ result = 'refused'; user = "$env:USERDOMAIN\$env:USERNAME" }
}

# "-Level Low,Medium" chega como um texto só quando o script roda com powershell -File.
# O Prompt de Comando (cmd) não reconhece a aspa simples: ela chega aqui como parte do texto.
function Split-Lista {
    param([string[]]$Valor)
    return @($Valor | ForEach-Object { "$_" -split '[,;"'' ]+' } | Where-Object { $_ })
}

function Test-Campo {
    param($Objeto, [string]$Nome)
    return ($null -ne $Objeto) -and ($null -ne $Objeto.PSObject.Properties[$Nome])
}

function Get-Campo {
    param($Objeto, [string]$Nome, $Padrao = $null)
    if (Test-Campo $Objeto $Nome) { return $Objeto.$Nome }
    return $Padrao
}

# --- requisitos -----------------------------------------------------------------------------

# Papel e versão desta máquina, e o catálogo feito para ela ('' quando não há).
function Get-SistemaLocal {
    $tipo = (Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType
    $windows = Get-ItemProperty -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int]$windows.CurrentBuildNumber
    $papel = switch ($tipo) { 'LanmanNT' { 'dc' } 'ServerNT' { 'ms' } default { 'w' } }
    $nome = "$($windows.ProductName)"
    if ($papel -eq 'w') {
        # O registro do Windows 11 ainda se apresenta como "Windows 10".
        $perfil = if ($build -ge 22000) { $nome = $nome -replace 'Windows 10', 'Windows 11'; 'w11' } else { '' }
    }
    else {
        $nome = $(if ($script:Ingles) { "$nome, $(if ($papel -eq 'dc') { 'domain controller' } else { 'member server' })" } else { "$nome, $(if ($papel -eq 'dc') { 'controlador de domínio' } else { 'servidor membro' })" })
        # O número do build não muda com atualização: é ele que separa uma versão do Windows Server da outra
        $perfil = "$papel$(@{ '9600' = '2012'; '14393' = '2016'; '17763' = '2019'; '20348' = '2022' }["$build"])"
        if (@($script:Perfis.Keys) -notcontains $perfil) { $perfil = '' }
    }
    # Core, CoreN, CoreSingleLanguage e CoreCountrySpecific são os nomes internos do Windows Home
    return @{ Papel = $papel; Build = $build; Nome = $nome; Perfil = $perfil; Home = $papel -eq 'w' -and "$(Get-Campo $windows 'EditionID' '')" -like 'Core*' }
}

# No Home o valor é gravado e o Check o encontra, mas a Microsoft não dá suporte a política de grupo nesta edição.
function Get-AvisoHome {
    return (Select-Texto 'Windows Home: nesta edição, parte das políticas pode não ter efeito. O ArmorW confere o valor gravado, então a proteção real pode ser menor que a adesão.' 'Windows Home: in this edition, some policies may have no effect. ArmorW checks the saved value, so the real protection may be lower than the compliance.')
}

# Os controles deste Windows, tirados da tabela que está no fim do arquivo.
function Read-Catalogo {
    param([string]$Nome)
    $textos = if ($script:Ingles) { 6, 8, 10, 12, 14 } else { 5, 7, 9, 11, 13 }
    $controles = foreach ($linha in Get-Tabela) {
        $campo = $linha -split '\|'
        # O mesmo controle pode ter outro número em outra versão do Windows: "5.1:w11,ms2022 5.2:ms2016"
        $id = ''
        foreach ($par in $campo[0] -split ' ') {
            $numero, $onde = $par -split ':'
            if (-not $onde -or ($onde -split ',') -contains $Nome) { $id = $numero; break }
        }
        if (-not $id) { continue }
        $itens = $campo[4] | ConvertFrom-Json
        New-Object PSObject -Property @{
            id = $id; nivel = $campo[1]; tipo = $campo[2]; escopo = $campo[3]; itens = @($itens | Where-Object { $_ })
            secao = $campo[$textos[0]]; titulo = $campo[$textos[1]]; motivo = $campo[$textos[2]]; justificativa = $campo[$textos[3]]; mao = $campo[$textos[4]]
        }
    }
    # Os próprios vêm depois: quando mexem no mesmo lugar que outro, pedem o mesmo ou mais, e o último vale
    $controles = @($controles | Sort-Object { "$([int](Test-Proprio $_.id)) $(@($_.id -split '\.' | ForEach-Object { $_.PadLeft(4, '0') }) -join '.')" })
    return @{ perfil = $Nome; nome = $script:Perfis[$Nome]; controles = $controles }
}

# Controle criado para este projeto, fora do que serviu de base: aplica igual, mas tem a sua própria conta.
function Test-Proprio {
    param([string]$Id)
    return $Id -like 'P.*'
}

function Test-Requisito {
    param([string]$PerfilEscolhido)
    $lista = @()
    $novo = { param($Codigo, $Ok, $Item, $Como) @{ Codigo = $Codigo; Ok = [bool]$Ok; Item = $Item; Como = $Como } }

    # Salvo em outra codificação, os acentos se perdem e estragam os relatórios. A dica vai sem acento de
    # propósito: é ela que aparece quando isso acontece.
    $lista += & $novo 'FILE_ENCODING' ('ã' -eq "$([char]227)") (Select-Texto 'Os acentos deste arquivo se perderam na copia.' 'The accents of this file were lost in the copy.') (Select-Texto 'Baixe o ArmorW.ps1 de novo, pelo botao Download raw file do GitHub, e nao salve por cima em outro editor.' 'Download ArmorW.ps1 again, with the Download raw file button on GitHub, and do not save over it in another editor.')

    $v = $PSVersionTable.PSVersion
    $lista += & $novo 'POWERSHELL_VERSION' (($v.Major -gt 5) -or ($v.Major -eq 5 -and $v.Minor -ge 1)) (Select-Texto "O PowerShell daqui é o $v, e o ArmorW precisa do 5.1 ou mais novo." "This is PowerShell $v, and ArmorW needs 5.1 or newer.") (Select-Texto 'Instale o Windows Management Framework 5.1: https://aka.ms/wmf51download' 'Install Windows Management Framework 5.1: https://aka.ms/wmf51download')

    # Um processo de 32 bits grava em Wow6432Node e a política não valeria.
    $lista += & $novo 'PROCESS_32BIT' (-not $env:PROCESSOR_ARCHITEW6432) (Select-Texto 'Este é o PowerShell de 32 bits.' 'This is the 32-bit PowerShell.') (Select-Texto 'Abra o Windows PowerShell comum, não o "(x86)".' 'Open the regular Windows PowerShell, not the "(x86)" one.')

    $grupos = (Invoke-Nativo 'whoami.exe' @('/groups', '/fo', 'csv', '/nh')).Saida -join "`n"
    $lista += & $novo 'NOT_ADMIN' ($grupos -match 'S-1-16-(12288|16384)') (Select-Texto 'Esta janela não está como administrador.' 'This window is not running as administrator.') (Select-Texto 'Clique com o botão direito no PowerShell ou no Prompt de Comando, escolha Executar como administrador e rode de novo.' 'Right-click PowerShell or Command Prompt, choose Run as administrator and run it again.')

    foreach ($exe in 'reg.exe', 'secedit.exe', 'auditpol.exe', 'icacls.exe', 'wevtutil.exe') {
        $caminho = Join-Path $env:SystemRoot "System32\$exe"
        $roda = $false
        if (Test-Path -LiteralPath $caminho) {
            try { $null = Invoke-Nativo $caminho @('/?'); $roda = $true } catch { $roda = $false }
        }
        $lista += & $novo 'PROGRAM_BLOCKED' $roda (Select-Texto "O $exe não abre nesta máquina." "$exe does not start on this machine.") (Select-Texto "Libere $caminho no AppLocker, no WDAC ou no antivírus." "Allow $caminho in AppLocker, WDAC or the antivirus.")
    }

    $nome = (Get-SistemaLocal).Nome
    $perfis = @($script:Perfis.Keys | ForEach-Object { $_.ToUpper() }) -join ', '
    $lista += & $novo 'UNSUPPORTED_SYSTEM' $PerfilEscolhido $(if ($script:Ingles) { "There are no controls for this system: $nome. Available: $(@($script:Perfis.Values) -join '; ')." } else { "Não há controles para este sistema: $nome. Há para: $(@($script:Perfis.Values) -join '; ')." }) (Select-Texto "Cada Windows tem os seus controles e valores. Para usar os de outro mesmo assim, rode antes o Analyze com -Role $perfis." "Each Windows version has its own controls and values. To use the ones of another version anyway, run Analyze first with -Role $perfis.")

    $unidade = $BackupPath.Substring(0, 1)
    $disco = Get-PSDrive -Name $unidade -ErrorAction SilentlyContinue
    $lista += & $novo 'LOW_DISK' ($disco -and $disco.Free -gt 50MB) (Select-Texto "Faltam 50 MB livres em ${unidade}: para o backup." "50 MB of free space are needed on ${unidade}: for the backup.") (Select-Texto "Libere espaço em ${unidade}: ou use -BackupPath em outro disco." "Free up space on ${unidade}: or use -BackupPath on another disk.")
    return $lista
}

# Só fala do que falta: com tudo certo, não escreve nada
function Show-Requisito {
    param($Lista)
    $faltam = @($Lista | Where-Object { -not $_.Ok })
    if (-not $faltam) { return $true }
    # Se já dá para gravar na pasta, o motivo fica registrado mesmo sem a execução ter começado
    if (-not @($faltam | Where-Object { $_.Codigo -in 'NOT_ADMIN', 'LOW_DISK', 'PROGRAM_BLOCKED', 'PROCESS_32BIT', 'FILE_ENCODING' })) {
        try { Initialize-PastaBackup; Initialize-Log } catch { $script:ExecutionLog = $null }
    }
    Write-Tela ''
    Write-Tela (Select-Texto 'Falta isto para o ArmorW funcionar. Nada foi alterado.' 'This is missing for ArmorW to work. Nothing was changed.') -ForegroundColor Yellow
    foreach ($r in $faltam) { Write-Recusa $r.Codigo $r.Item $r.Como }
    return $false
}

# --- ponto de restauração ---

# O último ponto do Windows. Servidor não tem o recurso; sem consulta possível, Ultimo volta vazio e Lido falso.
function Get-PontoRestauracao {
    $papel = (Get-SistemaLocal).Papel
    if ($papel -ne 'w') { return @{ Papel = $papel; Ligado = $false; Lido = $true; Ultimo = $null } }
    $raiz = 'Microsoft\Windows NT'
    $ligado = "$((Read-ValorRegistro "HKLM\SOFTWARE\$raiz\CurrentVersion\SystemRestore" 'RPSessionInterval').Valor)" -ne '0' -and
    "$((Read-ValorRegistro "HKLM\SOFTWARE\Policies\$raiz\SystemRestore" 'DisableSR').Valor)" -ne '1'
    $ultimo = $null
    try {
        $ponto = @(Get-CimInstance -Namespace 'root/default' -ClassName 'SystemRestore' -ErrorAction Stop | Sort-Object SequenceNumber)
        # A data vem como 20261230134500.000000-000, em UTC
        if ($ponto -and "$($ponto[-1].CreationTime)" -match '^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)') { $ultimo = [datetime]"$($Matches[1])-$($Matches[2])-$($Matches[3])T$($Matches[4]):$($Matches[5]):$($Matches[6])Z" }
        $lido = $true
    }
    catch { $lido = $false }
    return @{ Papel = $papel; Ligado = $ligado; Lido = $lido; Ultimo = $ultimo }
}

# O backup do ArmorW desfaz o que o ArmorW mudou; o ponto de restauração serve para quando nem o Windows abre direito.
function Show-PontoRestauracao {
    $p = Get-PontoRestauracao
    $quando = if ($p.Ultimo) { Get-Date $p.Ultimo -Format $(Select-Texto 'dd/MM/yyyy HH:mm' 'yyyy-MM-dd HH:mm') } else { '' }
    Write-Registro 'RESTORE_POINT' 'info' (Select-Texto 'Recomendação de ponto de restauração mostrada' 'Restore point recommendation shown') ([ordered]@{ available = ($p.Papel -eq 'w'); enabled = $p.Ligado; last = $(if ($p.Ultimo) { Get-Date $p.Ultimo -Format 's' }) })
    Write-Tela ''
    if ($p.Papel -ne 'w') {
        Write-Tela (Select-Texto 'Recomendado antes de aplicar: uma cópia de segurança do servidor' 'Recommended before applying: a safety copy of the server') -ForegroundColor Cyan
        Write-Tela (Select-Texto '  O Windows Server não tem ponto de restauração. Tire um snapshot da máquina virtual ou faça um backup completo.' '  Windows Server has no restore points. Take a snapshot of the virtual machine or make a full backup.')
        if ($p.Papel -eq 'dc') {
            Write-Tela (Select-Texto '  Em controlador de domínio, prefira o backup do estado do sistema (recurso Backup do Windows Server):' '  On a domain controller, prefer a system state backup (Windows Server Backup feature):')
            Write-Tela '    wbadmin start systemstatebackup -backupTarget:E:'
        }
        return
    }
    if ($p.Ultimo -and $p.Ultimo -gt (Get-Date).AddDays(-1)) {
        Write-Tela (Select-Texto "Ponto de restauração do Windows: há um de $quando." "Windows restore point: there is one from $quando.") -ForegroundColor Green
        return
    }
    Write-Tela (Select-Texto 'Recomendado antes de aplicar: um ponto de restauração do Windows' 'Recommended before applying: a Windows restore point') -ForegroundColor Cyan
    if (-not $p.Ligado) { Write-Tela (Select-Texto '  A Proteção do Sistema está desligada nesta máquina.' '  System Protection is off on this machine.') }
    elseif ($p.Ultimo) { Write-Tela (Select-Texto "  O último é de $quando." "  The last one is from $quando.") }
    elseif ($p.Lido) { Write-Tela (Select-Texto '  Nenhum encontrado nesta máquina.' '  None found on this machine.') }
    Write-Tela (Select-Texto '  Para criar, em outra janela do Windows PowerShell como administrador:' '  To create one, in another Windows PowerShell window as administrator:')
    if (-not $p.Ligado) { Write-Tela "    Enable-ComputerRestore -Drive '$env:SystemDrive\'" }
    Write-Tela "    Checkpoint-Computer -Description '$(Select-Texto 'Antes do ArmorW' 'Before ArmorW')' -RestorePointType MODIFY_SETTINGS"
    Write-Tela (Select-Texto '  O backup do ArmorW desfaz o que ele muda. O ponto é a segunda saída, se o Windows não abrir direito.' '  The ArmorW backup undoes what ArmorW changes. The restore point is the second way out, if Windows does not start properly.')
}

# --- leitura do estado atual ----------------------------------------------------------------

function ConvertTo-CaminhoRegistro {
    param([string]$Chave)
    return $Chave -replace '^HKLM\\', 'Registry::HKEY_LOCAL_MACHINE\' -replace '^HKU\\', 'Registry::HKEY_USERS\' -replace '^HKCU\\', 'Registry::HKEY_CURRENT_USER\'
}

function Read-ValorRegistro {
    param([string]$Chave, [string]$Nome)
    $caminho = ConvertTo-CaminhoRegistro $Chave
    if (-not $script:CacheChave.ContainsKey($caminho)) {
        $lido = $null
        if (Test-Path -LiteralPath $caminho) {
            $lido = @{ Dados = Get-ItemProperty -LiteralPath $caminho }
        }
        $script:CacheChave[$caminho] = $lido
    }
    $chaveLida = $script:CacheChave[$caminho]
    if ($null -eq $chaveLida) { return @{ ChaveExiste = $false; Existe = $false; Tipo = ''; Valor = $null } }
    $ausente = @{ ChaveExiste = $true; Existe = $false; Tipo = ''; Valor = $null }
    if ($null -eq $chaveLida.Dados) { return $ausente }
    $prop = $chaveLida.Dados.PSObject.Properties[$Nome]
    if ($null -eq $prop) { return $ausente }

    $valor = $prop.Value
    if ($valor -is [int]) { $tipo = 'REG_DWORD' }
    elseif ($valor -is [long]) { $tipo = 'REG_QWORD' }
    elseif ($valor -is [byte[]]) { $tipo = 'REG_BINARY' }
    elseif ($valor -is [array]) { $tipo = 'REG_MULTI_SZ' }
    else {
        # O provedor já entrega %VAR% expandido; o reg.exe mostra o tipo e o texto original.
        $tipo = 'REG_SZ'
        $consulta = Invoke-Nativo 'reg.exe' @('query', ($Chave -replace '^HKLM', 'HKEY_LOCAL_MACHINE'), '/v', $Nome)
        foreach ($linha in $consulta.Saida) {
            if ($linha -match '\sREG_EXPAND_SZ\s{4}(.*)$') { $tipo = 'REG_EXPAND_SZ'; $valor = $Matches[1] }
        }
    }
    return @{ ChaveExiste = $true; Existe = $true; Tipo = $tipo; Valor = $valor }
}

function Read-PoliticaSeguranca {
    param([string]$Destino)
    if (Test-Path -LiteralPath $Destino) { Remove-Item -LiteralPath $Destino -Force }
    $r = Invoke-Nativo 'secedit.exe' @('/export', '/cfg', $Destino, '/quiet')
    if (-not (Test-Path -LiteralPath $Destino)) { Exit-ComErro 'SECEDIT_EXPORT' $(if ($script:Ingles) { "secedit did not export the local policy (code $($r.Codigo))." } else { "O secedit não exportou a política local (código $($r.Codigo))." }) `
            (Select-Texto 'Veja se o antivírus, o AppLocker ou o WDAC está bloqueando o programa, e rode de novo.' 'Check whether the antivirus, AppLocker or WDAC is blocking the program, and run it again.') }
    $politica = @{ Sistema = @{}; Direitos = @{} }
    $secao = ''
    foreach ($linha in Get-Content -LiteralPath $Destino) {
        if ($linha -match '^\[(.+)\]') { $secao = $Matches[1]; continue }
        if ($linha -notmatch '^\s*([^=]+?)\s*=\s*(.*?)\s*$') { continue }
        if ($secao -eq 'System Access') { $politica.Sistema[$Matches[1]] = $Matches[2] }
        if ($secao -eq 'Privilege Rights') { $politica.Direitos[$Matches[1]] = $Matches[2] }
    }
    return $politica
}

function Read-Auditoria {
    param([string]$Destino)
    if (Test-Path -LiteralPath $Destino) { Remove-Item -LiteralPath $Destino -Force }
    $r = Invoke-Nativo 'auditpol.exe' @('/backup', "/file:$Destino")
    if ($r.Codigo -ne 0 -or -not (Test-Path -LiteralPath $Destino)) { Exit-ComErro 'AUDITPOL_EXPORT' $(if ($script:Ingles) { "auditpol did not export the audit policy (code $($r.Codigo))." } else { "O auditpol não exportou a auditoria (código $($r.Codigo))." }) `
            (Select-Texto 'Veja se o antivírus, o AppLocker ou o WDAC está bloqueando o programa, e rode de novo.' 'Check whether the antivirus, AppLocker or WDAC is blocking the program, and run it again.') }
    $mapa = @{}
    # Cabeçalho, nomes e até o destino ("System", "Sistema") vêm no idioma do Windows; GUID e número
    # final, não. Linha de política por usuário traz conta (PC\nome) ou SID no destino e fica de fora.
    foreach ($linha in Get-Content -LiteralPath $Destino) {
        if ($linha -match '^[^,]*,(?!S-1-)[^,\\]+,.*(\{0CCE92[0-9A-F]{2}-[0-9A-F-]+\}).*,(\d)\s*$') { $mapa[$Matches[1].ToUpper()] = [int]$Matches[2] }
    }
    if ($mapa.Count -eq 0) { Exit-ComErro 'AUDITPOL_CONTENT' (Select-Texto "Não reconheci o conteúdo que o auditpol exportou." "The content exported by auditpol was not recognized.") `
            (Select-Texto "Abra $Destino. Se estiver vazio, rode auditpol /get /category:* nesta janela e veja a mensagem." "Open $Destino. If it is empty, run auditpol /get /category:* in this window and read the message.") }
    return $mapa
}

# Quem está com sessão aberta. Programa de backup ou de limpeza também carrega o registro de quem não está, e esses
# somem a qualquer momento: não entram na conta nem são mudados. O Windows cria Volatile Environment só no logon.
function Get-UsuarioComSessao {
    return @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
            ForEach-Object { $_.PSChildName } | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' -and (Test-Path -LiteralPath "Registry::HKEY_USERS\$_\Volatile Environment") })
}

# --- avaliação ------------------------------------------------------------------------------

function Test-ListaIgual {
    param([object[]]$Atual, [object[]]$Permitido)
    return -not @($Atual | Where-Object { $_ -and ($Permitido -notcontains $_) })
}

function Test-ItemRegistro {
    param($Item, $Lido)
    switch ($Item.op) {
        'ausente' { return -not $Lido.Existe }
        'sublista' { return (-not $Lido.Existe) -or (Test-ListaIgual @($Lido.Valor) @($Item.valor)) }
        'existe' { return $Lido.Existe -and ("$($Lido.Valor)" -ne '') }
    }
    if (-not $Lido.Existe) { return $false }
    if ($Item.tipo -eq 'REG_DWORD' -and $Lido.Valor -isnot [int]) { return $false }
    # Alguns limites ficam gravados como texto; comparar texto diria que "10" é menor que "5"
    $numero = $null
    if ($Item.op -in 'min', 'max', 'faixa') { if ("$($Lido.Valor)" -match '^-?\d{1,10}$') { $numero = [long]"$($Lido.Valor)" } else { return $false } }
    switch ($Item.op) {
        'eq' { return "$($Lido.Valor)" -eq "$($Item.valor)" }
        'em' { return @($Item.aceitos | ForEach-Object { "$_" }) -contains "$($Lido.Valor)" }
        'min' { return $numero -ge $Item.limite }
        'max' { return ($numero -le $Item.limite) -and ($numero -gt 0) }
        'faixa' { return ($numero -ge $Item.minimo) -and ($numero -le $Item.maximo) }
    }
    Exit-ComErro 'CATALOG_CONTENT' $(if ($script:Ingles) { "Unknown operator in the catalog: $($Item.op)." } else { "Operador desconhecido no catálogo: $($Item.op)." }) `
            (Select-Texto 'O catálogo e o script são de versões diferentes. Baixe os dois de novo, da mesma versão.' 'The catalog and the script come from different versions. Download both again, from the same version.')
}

function Test-ItemSistema {
    param($Item, [string]$Bruto)
    $texto = $Bruto.Trim('"')
    if ($Item.op -eq 'diferente') { return $texto -ne $Item.proibido }
    if ($texto -notmatch '^-?\d+$') { return $false }
    $n = [int]$texto
    switch ($Item.op) {
        'eq' { return $n -eq $Item.valor }
        # -1 em LockoutDuration é "até um administrador desbloquear": mais rígido que o pedido
        'min' { return ($n -ge $Item.limite) -or ($n -eq -1 -and $Item.chave -eq 'LockoutDuration') }
        'max' { return ($n -le $Item.limite) -and ($n -gt 0) }
    }
    Exit-ComErro 'CATALOG_CONTENT' $(if ($script:Ingles) { "Unknown operator in the catalog: $($Item.op)." } else { "Operador desconhecido no catálogo: $($Item.op)." }) `
            (Select-Texto 'O catálogo e o script são de versões diferentes. Baixe os dois de novo, da mesma versão.' 'The catalog and the script come from different versions. Download both again, from the same version.')
}

function Resolve-Direito {
    param($Item, [string]$Bruto)
    $atual = @($Bruto -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $pedido = @($Item.sids | ForEach-Object { "*$_" })
    if ($Item.modo -eq 'inclui') {
        $falta = @($pedido | Where-Object { $atual -notcontains $_ })
        return @{ Conforme = ($falta.Count -eq 0); Novo = (@($atual) + @($falta)) -join ',' }
    }
    $sobra = @(); $manter = @()
    foreach ($quem in $atual) {
        $tolerado = $false
        foreach ($t in @($Item.tolerados)) { if ($quem -match "^\*$t$") { $tolerado = $true } }
        if ($tolerado) { $manter += $quem }
        elseif ($pedido -notcontains $quem) { $sobra += $quem }
    }
    $vazioIndevido = ($atual.Count -eq 0) -and ($pedido.Count -gt 0)
    return @{ Conforme = ($sobra.Count -eq 0 -and -not $vazioIndevido); Novo = (@($pedido) + @($manter)) -join ',' }
}

function Format-Valor {
    param($Valor)
    if ("$Valor" -eq '') { return (Select-Texto '(vazio)' '(empty)') }
    return @($Valor) -join ','
}

function Format-Auditoria {
    param([int]$Valor)
    return @((Select-Texto 'Sem auditoria' 'No auditing'), (Select-Texto 'Êxito' 'Success'), (Select-Texto 'Falha' 'Failure'), (Select-Texto 'Êxito e falha' 'Success and failure'))[$Valor -band 3]
}

function Format-PorTipo {
    param([string]$Tipo, $Valor)
    if ($Tipo -eq 'auditoria') { return Format-Auditoria $Valor }
    if ($Tipo -eq 'log') { return "$([long]$Valor -shr 20) MB" }
    return Format-Valor $Valor
}

# Tamanho de um log que não tem política própria, em bytes. Devolve nada se o log não existe.
function Read-TamanhoCanal {
    param([string]$Log)
    $r = Invoke-Nativo 'wevtutil.exe' @('gl', $Log, '/f:xml')
    if ($r.Codigo -eq 15007) { return }
    if ($r.Codigo -ne 0 -or ($r.Saida -join ' ') -notmatch '<maxSize>(\d+)</maxSize>') { Exit-ComErro 'WEVTUTIL_READ' $(if ($script:Ingles) { "wevtutil did not report the size of the $Log log (code $($r.Codigo))." } else { "O wevtutil não informou o tamanho do log $Log (código $($r.Codigo))." }) `
            (Select-Texto 'Veja se o serviço Log de Eventos do Windows está em execução.' 'Check whether the Windows Event Log service is running.') }
    return [long]$Matches[1]
}

# Tamanho atual do log, em KB. A política vence o que foi configurado com wevtutil: sem olhar isto, aplicar
# o mínimo pedido encolheria um log que alguém já tinha aumentado.
function Get-TamanhoLog {
    param([string]$Log)
    $lido = Read-ValorRegistro "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\$Log" 'MaxSize'
    if ("$($lido.Valor)" -notmatch '^\d+$') { return 0 }
    return [long]$lido.Valor -shr 10
}

# Devolve a situação do controle e as mudanças que faltam, cada uma já com o valor atual.
function Get-Situacao {
    param($Controle, $Contexto)
    if ($Controle.tipo -eq 'manual') { return @{ Controle = $Controle; Situacao = 'Conferir à mão'; Mudancas = @(); Lidos = @(); Valores = @() } }
    # Valores vai para a foto do Check: tudo o que existe, inclusive o que já está certo
    $valores = @(); $guardar = { param($Tipo, $Chave, $Valor) [ordered]@{ controle = $Controle.id; tipo = $Tipo; chave = $Chave; nome = ''; existia = $true; tipoAnterior = ''; valor = $Valor } }
    $mudancas = @(); $lidos = @(); $aplicaveis = 0; $faltaParametro = $false
    foreach ($item in @($Controle.itens)) {
        $parametro = Get-Campo $item 'parametro'
        $informado = if ($parametro) { [string](Get-Campo $Contexto.Parametros $parametro '') } else { '' }

        if ($Controle.tipo -eq 'registro') {
            $chaves = @($item.chave)
            if ($item.chave -like 'HKU\`*\*') { $chaves = @($Contexto.Usuarios | ForEach-Object { $item.chave -replace '^HKU\\\*', "HKU\$_" }) }
            foreach ($chave in $chaves) {
                $lido = Read-ValorRegistro $chave $item.nome
                if ((Get-Campo $item 'seExiste' $false) -and -not $lido.ChaveExiste) { continue }
                $aplicaveis++
                $lidos += Format-Valor $lido.Valor
                $valores += [ordered]@{ controle = $Controle.id; tipo = 'registro'; chave = $chave; nome = $item.nome; existia = $lido.Existe; tipoAnterior = $lido.Tipo; valor = $lido.Valor }
                if (Test-ItemRegistro $item $lido) { continue }
                if ($parametro -and -not $informado) { $faltaParametro = $true; continue }
                $novo = if ($parametro) { $informado } else { $item.valor }
                if ($item.nome -eq 'MaxSize' -and $chave -match '\\EventLog\\([^\\]+)$') {
                    $tem = Get-TamanhoLog $Matches[1]
                    if ($tem -gt $novo) { $novo = $tem }
                }
                $mudancas += @{
                    tipo = 'registro'; chave = $chave; nome = $item.nome; apagar = ($item.op -eq 'ausente'); novoTipo = $item.tipo; novo = $novo
                    existia = $lido.Existe; tipoAnterior = $lido.Tipo; anterior = $lido.Valor
                }
            }
        }
        elseif ($Controle.tipo -eq 'sistema') {
            if (-not $Contexto.Politica.Sistema.ContainsKey($item.chave)) { continue }
            $aplicaveis++
            $bruto = $Contexto.Politica.Sistema[$item.chave]
            $lidos += Format-Valor $bruto
            $valores += & $guardar 'sistema' $item.chave $bruto
            if (Test-ItemSistema $item $bruto) { continue }
            if ($parametro -and -not $informado) { $faltaParametro = $true; continue }
            $novo = if ($parametro) { '"' + $informado + '"' } else { "$($item.valor)" }
            $mudancas += @{ tipo = 'sistema'; chave = $item.chave; novo = $novo; anterior = $bruto }
        }
        elseif ($Controle.tipo -eq 'direito') {
            $aplicaveis++
            $bruto = ''
            if ($Contexto.Politica.Direitos.ContainsKey($item.privilegio)) { $bruto = $Contexto.Politica.Direitos[$item.privilegio] }
            $lidos += Format-Valor $bruto
            $valores += & $guardar 'direito' $item.privilegio $bruto
            $r = Resolve-Direito $item $bruto
            if (-not $r.Conforme) { $mudancas += @{ tipo = 'direito'; chave = $item.privilegio; novo = $r.Novo; anterior = $bruto } }
        }
        elseif ($Controle.tipo -eq 'auditoria') {
            $guid = $item.guid.ToUpper()
            if (-not $Contexto.Auditoria.ContainsKey($guid)) { continue }
            $aplicaveis++
            $agora = $Contexto.Auditoria[$guid]
            $lidos += Format-Auditoria $agora
            $valores += & $guardar 'auditoria' $guid $agora
            $junto = $agora -bor $item.valor
            if ($junto -ne $agora) { $mudancas += @{ tipo = 'auditoria'; chave = $guid; novo = $junto; anterior = $agora } }
        }
        elseif ($Controle.tipo -eq 'log') {
            $agora = Read-TamanhoCanal $item.log
            if ($null -eq $agora) { continue }
            $aplicaveis++
            $lidos += Format-PorTipo 'log' $agora
            $valores += & $guardar 'log' $item.log $agora
            if ($agora -lt $item.valor) { $mudancas += @{ tipo = 'log'; chave = $item.log; novo = $item.valor; anterior = $agora } }
        }
        else { Exit-ComErro 'CATALOG_CONTENT' $(if ($script:Ingles) { "Unknown type in the catalog: $($Controle.tipo)." } else { "Tipo desconhecido no catálogo: $($Controle.tipo)." }) `
            (Select-Texto 'O catálogo e o script são de versões diferentes. Baixe os dois de novo, da mesma versão.' 'The catalog and the script come from different versions. Download both again, from the same version.') }
    }

    $situacao = 'Conforme'
    if ($aplicaveis -eq 0) { $situacao = 'Não se aplica' }
    elseif ($mudancas.Count -gt 0) { $situacao = 'Pendente' }
    elseif ($faltaParametro) { $situacao = 'Falta parâmetro' }
    if ($situacao -eq 'Pendente' -and (Get-Campo $Controle 'escopo') -eq 'dominio') { $situacao = 'Só por GPO'; $mudancas = @() }
    # Depende de instalar um programa: o ArmorW mostra que falta e diz como resolver
    if ($situacao -eq 'Pendente' -and (Get-Campo $Controle 'mao')) { $situacao = 'Corrigir à mão'; $mudancas = @() }
    return @{ Controle = $Controle; Situacao = $situacao; Mudancas = $mudancas; Lidos = $lidos; Valores = $valores }
}

function Get-Contexto {
    param([string]$Pasta)
    $script:CacheChave = @{}
    $parametros = New-Object PSObject -Property @{ NewAdministratorName = $AdministratorName; NewGuestName = $GuestName; LegalNoticeCaption = $LegalNoticeTitle; LegalNoticeText = $LegalNoticeText }
    return @{
        Politica = Read-PoliticaSeguranca (Join-Path $Pasta 'politica-local.inf')
        Auditoria = Read-Auditoria (Join-Path $Pasta 'auditoria.csv')
        Usuarios = Get-UsuarioComSessao
        Parametros = $parametros
    }
}

function Get-Avaliacao {
    param($Controles, [string]$Pasta)
    $contexto = Get-Contexto $Pasta
    $script:Contexto = $contexto
    $lista = @()
    foreach ($c in $Controles) {
        # Uma chave ilegível não pode esconder a situação dos outros controles
        try { $lista += Get-Situacao $c $contexto }
        catch {
            $causa = Get-CausaErro $_
            Write-Registro 'CONTROL' 'aviso' "$(Select-Texto 'Não consegui ler' 'Could not read') $($c.id) $($c.titulo): $($causa.Motivo)" ([ordered]@{
                    control = $c.id; result = 'unreadable'; error = $causa.Codigo; reason = $causa.Motivo; fix = $causa.Solucao; where = $causa.Onde; detail = $causa.Detalhe
                })
            $lista += @{ Controle = $c; Situacao = 'Erro de leitura'; Mudancas = @(); Lidos = @(); Valores = @(); Erro = "$($causa.Motivo) $($causa.Solucao)" }
        }
    }
    return $lista
}

# --- escrita --------------------------------------------------------------------------------

# Cria a chave que falta, um degrau por vez: New-Item -Force apagaria uma chave existente.
function Initialize-Chave {
    param([string]$Chave)
    $partes = $Chave -split '\\'
    $acumulado = $partes[0]
    $criadas = @()
    for ($i = 1; $i -lt $partes.Count; $i++) {
        $acumulado = "$acumulado\$($partes[$i])"
        $caminho = ConvertTo-CaminhoRegistro $acumulado
        if ($i -ge 2 -and -not (Test-Path -LiteralPath $caminho)) {
            $null = New-Item -Path $caminho
            $criadas += $acumulado
        }
    }
    return $criadas
}

function Write-ValorRegistro {
    param([string]$Chave, [string]$Nome, [string]$Tipo, $Valor)
    if ($Tipo -eq 'REG_MULTI_SZ') { $Valor = [string[]]@($Valor | Where-Object { $_ }) }
    if ($Tipo -eq 'REG_BINARY') { $Valor = [byte[]]@($Valor) }
    $null = New-ItemProperty -LiteralPath (ConvertTo-CaminhoRegistro $Chave) -Name $Nome -PropertyType $script:TiposValor[$Tipo] -Value $Valor -Force
}

# reg.exe porque Remove-ItemProperty trata o "*" de \\*\NETLOGON como curinga.
function Clear-ValorRegistro {
    param([string]$Chave, [string]$Nome)
    $r = Invoke-Nativo 'reg.exe' @('delete', $Chave, '/v', $Nome, '/f')
    if ($r.Codigo -ne 0) { Exit-ComErro 'REGISTRY_DELETE' $(if ($script:Ingles) { "Could not delete $Chave\$Nome (reg.exe, code $($r.Codigo))." } else { "Não consegui apagar $Chave\$Nome (reg.exe, código $($r.Codigo))." }) `
            (Select-Texto 'Veja se uma GPO, o antivírus ou a Proteção contra Adulteração do Defender guarda esse valor.' 'Check whether a GPO, the antivirus or Defender Tamper Protection holds this value.') }
}

function Write-PoliticaSeguranca {
    param([object[]]$Mudancas, [string]$Pasta, [string]$Rotulo)
    if (-not $Mudancas) { return }
    $sistema = @($Mudancas | Where-Object { $_.tipo -eq 'sistema' } | ForEach-Object { "$($_.chave) = $($_.novo)" })
    $direitos = @($Mudancas | Where-Object { $_.tipo -eq 'direito' } | ForEach-Object { "$($_.chave) = $($_.novo)" })
    $linhas = @('[Unicode]', 'Unicode=yes')
    if ($sistema) { $linhas += @('[System Access]') + $sistema }
    if ($direitos) { $linhas += @('[Privilege Rights]') + $direitos }
    $linhas += @('[Version]', 'signature="$CHICAGO$"', 'Revision=1')
    $inf = Join-Path $Pasta "$Rotulo.inf"
    Set-Content -LiteralPath $inf -Value $linhas -Encoding Unicode
    $r = Invoke-Nativo 'secedit.exe' @('/configure', '/db', (Join-Path $Pasta "$Rotulo.sdb"), '/cfg', $inf, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/log', (Join-Path $Pasta "$Rotulo.log"), '/quiet')
    Write-Registro 'POLICY' $(if ($r.Codigo) { 'aviso' } else { 'info' }) "$(Select-Texto 'Política local gravada pelo secedit, código' 'Local policy written by secedit, code') $($r.Codigo)" ([ordered]@{ code = $r.Codigo; detail = $(if ($r.Codigo) { Join-Path $Pasta "$Rotulo.log" }) })
    if ($r.Codigo) { return $r.Codigo }
}

function Write-Auditoria {
    param([string]$Guid, [int]$Valor)
    $sucesso = if ($Valor -band 1) { 'enable' } else { 'disable' }
    $falha = if ($Valor -band 2) { 'enable' } else { 'disable' }
    $r = Invoke-Nativo 'auditpol.exe' @('/set', "/subcategory:$Guid", "/success:$sucesso", "/failure:$falha")
    if ($r.Codigo -ne 0) { Exit-ComErro 'AUDITPOL_SET' $(if ($script:Ingles) { "auditpol did not change subcategory $Guid (code $($r.Codigo))." } else { "O auditpol não mudou a subcategoria $Guid (código $($r.Codigo))." }) `
            (Select-Texto 'Veja se o antivírus, o AppLocker ou o WDAC está bloqueando o programa, e rode de novo.' 'Check whether the antivirus, AppLocker or WDAC is blocking the program, and run it again.') }
}

function Write-TamanhoCanal {
    param([string]$Log, [long]$Bytes)
    $r = Invoke-Nativo 'wevtutil.exe' @('sl', $Log, "/ms:$Bytes")
    if ($r.Codigo -ne 0) { Exit-ComErro 'WEVTUTIL_SET' $(if ($script:Ingles) { "wevtutil did not change the size of the $Log log (code $($r.Codigo))." } else { "O wevtutil não mudou o tamanho do log $Log (código $($r.Codigo))." }) `
            (Select-Texto 'Veja se o serviço Log de Eventos do Windows está em execução.' 'Check whether the Windows Event Log service is running.') }
}

# --- backup ---------------------------------------------------------------------------------

# C:\Temp costuma aceitar escrita de qualquer usuário. Sem travar a pasta, alguém poderia
# adulterar um backup e fazer o administrador gravar valores escolhidos por ele.
function Test-Atalho {
    param([string]$Caminho)
    return "$((Get-Item -LiteralPath $Caminho -Force).Attributes)" -match 'ReparsePoint'
}

# Volta a permissão ao que vem da pasta de cima. O /grant:r sozinho não basta: ele troca só as contas
# citadas, e uma permissão dada direto a outra pessoa sobreviveria.
function Clear-Permissao {
    param([string]$Caminho, [switch]$TomarPosse)
    if ($TomarPosse) { $null = Invoke-Nativo 'icacls.exe' @($Caminho, '/setowner', '*S-1-5-32-544') }
    $r = Invoke-Nativo 'icacls.exe' @($Caminho, '/reset')
    if ($r.Codigo -ne 0) { Exit-ComErro 'FOLDER_PROTECT' $(if ($script:Ingles) { "Could not protect $Caminho (icacls, code $($r.Codigo))." } else { "Não consegui proteger $Caminho (icacls, código $($r.Codigo))." }) `
            (Select-Texto 'A pasta precisa estar em um disco local NTFS e sem arquivo aberto por outro programa. Outra opção é -BackupPath.' 'The folder must be on a local NTFS disk, with no file open in another program. Another option is -BackupPath.') }
}

function Initialize-PastaBackup {
    if (-not (Test-Path -LiteralPath $BackupPath)) { $null = New-Item -ItemType Directory -Path $BackupPath -Force }
    if (Test-Atalho $BackupPath) { Exit-ComErro 'FOLDER_IS_LINK' (Select-Texto "$BackupPath é um atalho para outro lugar." "$BackupPath is a link to another place.") `
            (Select-Texto 'Remova o atalho, ou use -BackupPath com uma pasta de verdade.' 'Remove the link, or use -BackupPath with a real folder.') }
    Clear-Permissao $BackupPath -TomarPosse
    $r = Invoke-Nativo 'icacls.exe' @($BackupPath, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
    if ($r.Codigo -ne 0) { Exit-ComErro 'FOLDER_PROTECT' $(if ($script:Ingles) { "Could not protect $BackupPath (icacls, code $($r.Codigo))." } else { "Não consegui proteger $BackupPath (icacls, código $($r.Codigo))." }) `
            (Select-Texto 'A pasta precisa estar em um disco local NTFS e sem arquivo aberto por outro programa. Outra opção é -BackupPath.' 'The folder must be on a local NTFS disk, with no file open in another program. Another option is -BackupPath.') }
    # Um nível por vez, sem /T e sem seguir atalho: alguém pode ter plantado um que leve a outra pasta.
    # Backup de dono não confiável fica como está; a restauração o recusa.
    foreach ($pasta in Get-ChildItem -LiteralPath $BackupPath -Directory -Force) {
        $trabalho = $pasta.Name -eq 'trabalho'
        if (Test-Atalho $pasta.FullName) {
            if ($trabalho) { Exit-ComErro 'FOLDER_IS_LINK' $(if ($script:Ingles) { "$($pasta.FullName) is a link to another place." } else { "$($pasta.FullName) é um atalho para outro lugar." }) `
            (Select-Texto 'Remova o atalho e rode de novo.' 'Remove the link and run it again.') }
            continue
        }
        if (-not $trabalho -and -not (Test-DonoConfiavel $pasta.FullName)) { continue }
        Clear-Permissao $pasta.FullName -TomarPosse:$trabalho
        foreach ($arquivo in Get-ChildItem -LiteralPath $pasta.FullName -File -Force) {
            if (Test-Atalho $arquivo.FullName) { continue }
            if ($trabalho -or (Test-DonoConfiavel $arquivo.FullName)) { Clear-Permissao $arquivo.FullName -TomarPosse:$trabalho }
        }
    }
}

function Get-PastaTrabalho {
    $pasta = Join-Path $BackupPath 'trabalho'
    if (-not (Test-Path -LiteralPath $pasta)) { $null = New-Item -ItemType Directory -Path $pasta }
    return $pasta
}

# Tira um a um só os arquivos que o script cria: com -BackupPath, "trabalho" pode ser uma pasta que já existia.
function Clear-PastaTrabalho {
    $pasta = Join-Path $BackupPath 'trabalho'
    try {
        foreach ($nome in 'politica-local.inf', 'auditoria.csv', 'ArmorW-relatorio.xlsx') {
            $arquivo = Join-Path $pasta $nome
            if (Test-Path -LiteralPath $arquivo) { Remove-Item -LiteralPath $arquivo -Force }
        }
        if ((Test-Path -LiteralPath $pasta) -and -not (Get-ChildItem -LiteralPath $pasta -Force)) { Remove-Item -LiteralPath $pasta -Force }
    }
    catch {
        $causa = Get-CausaErro $_
        Write-Registro 'CLEANUP' 'aviso' "$(Select-Texto 'Não consegui limpar a pasta trabalho' 'Could not clean the trabalho folder'): $($causa.Motivo)" ([ordered]@{
                result = 'failure'; error = $causa.Codigo; reason = $causa.Motivo; where = $causa.Onde; detail = $causa.Detalhe
                fix = (Select-Texto 'Feche o programa que está com o arquivo aberto. A próxima execução tenta de novo.' 'Close the program that has the file open. The next run tries again.')
            })
    }
}

function Test-DonoConfiavel {
    param([string]$Caminho)
    return (Get-Acl -LiteralPath $Caminho).Sddl -match '^O:(BA|SY|LA|DA|EA|S-1-5-21-[\d-]+-(500|512|519))G:'
}

# --- foto: o backup que o Check salva ---
# Cada foto é uma pasta com a data e a hora: o valor de cada item de todos os controles, a política local e a
# auditoria. O Apply não cria backup: antes de mudar, anota na foto mais nova o que vai mudar e o valor anterior
# (apply-<data-hora>.json). O Restore desfaz essas anotações, e só elas: o que outra pessoa ou uma GPO mudou fica.
# Até a 0.13 cada aplicação tinha a própria pasta, com estado.json, e elas continuam valendo.

# Arquivo cortado volta vazio, e quem chamou decide: ele não pode sumir da lista em silêncio.
function Read-Json {
    param([string]$Caminho)
    try { return Get-Content -LiteralPath $Caminho -Raw -Encoding UTF8 | ConvertFrom-Json } catch { return $null }
}

# 20261230-091000 vira 30/12/2026 09:10
function Format-Carimbo {
    param([string]$Carimbo)
    if ($Carimbo -notmatch '^(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)\d\d$') { return $Carimbo }
    return (Select-Texto "$($Matches[3])/$($Matches[2])/$($Matches[1]) $($Matches[4]):$($Matches[5])" "$($Matches[1])-$($Matches[2])-$($Matches[3]) $($Matches[4]):$($Matches[5])")
}

# Duas execuções no mesmo segundo não podem usar o mesmo nome: uma apagaria o backup da outra.
function Get-NovoCarimbo {
    param([string]$Pasta, [string]$Modelo)
    while ($true) {
        $id = Get-Date -Format 'yyyyMMdd-HHmmss'
        if (-not (Test-Path -LiteralPath (Join-Path $Pasta ($Modelo -f $id)))) { return $id }
        Start-Sleep -Milliseconds 200
    }
}

# Da mais nova para a mais antiga, cada uma com as aplicações que ainda valem, também da mais nova para a mais antiga.
function Get-ListaFoto {
    if (-not (Test-Path -LiteralPath $BackupPath)) { return }
    foreach ($p in @(Get-ChildItem -LiteralPath $BackupPath -Directory | Where-Object { $_.Name -match '^\d{8}-\d{6}$' } | Sort-Object Name -Descending)) {
        $arquivo = Join-Path $p.FullName 'foto.json'
        $estado = Join-Path $p.FullName 'estado.json'
        $dados = $null; $aplicacoes = @()
        if (Test-Path -LiteralPath $arquivo) {
            $dados = Read-Json $arquivo
            $aplicacoes = @(foreach ($a in @(Get-ChildItem -LiteralPath $p.FullName -File | Where-Object { $_.Name -match '^apply-\d{8}-\d{6}\.json$' } | Sort-Object Name -Descending)) {
                    $marca = Join-Path $p.FullName "$($a.BaseName)-restaurado.txt"
                    if (Test-Path -LiteralPath $marca) { continue }
                    @{
                        Nome = $a.BaseName -replace '^apply-'; Foto = $p.Name; Pasta = $p.FullName; Arquivo = $a.FullName; Estado = Read-Json $a.FullName
                        Chaves = Join-Path $p.FullName "$($a.BaseName)-chaves.txt"; Marca = $marca; Rotulo = "$($a.BaseName)-restaurar"
                    }
                })
        }
        elseif (Test-Path -LiteralPath $estado) {
            $marca = Join-Path $p.FullName 'restaurado.txt'
            if (Test-Path -LiteralPath $marca) { continue }
            $aplicacoes = @(@{
                    Nome = $p.Name; Foto = $p.Name; Pasta = $p.FullName; Arquivo = $estado; Estado = Read-Json $estado
                    Chaves = Join-Path $p.FullName 'chaves-criadas.txt'; Marca = $marca; Rotulo = 'restaurar'
                })
        }
        else { continue }
        @{ Nome = $p.Name; Pasta = $p.FullName; Arquivo = $arquivo; Dados = $dados; Superada = (Test-Path -LiteralPath (Join-Path $p.FullName 'superada.txt')); Aplicacoes = $aplicacoes }
    }
}

# A foto em que o próximo Apply anota: só a mais nova serve, e só se for desta máquina, deste sistema e de um
# administrador. Assim a ordem das pastas é sempre a ordem em que as mudanças foram feitas.
function Get-FotoAtual {
    param([string]$Perfil)
    $f = Get-ListaFoto | Where-Object { -not $_.Superada } | Select-Object -First 1
    if ($f -and $f.Dados -and $f.Dados.maquina -eq $env:COMPUTERNAME -and $f.Dados.perfil -eq $Perfil -and (Test-DonoConfiavel $f.Pasta) -and (Test-DonoConfiavel $f.Arquivo)) { return $f }
}

# A restauração recusa o que não for de um administrador: melhor descobrir agora do que na hora de voltar.
function Protect-Backup {
    param([string]$Caminho, [string[]]$Mais = @())
    $null = Invoke-Nativo 'icacls.exe' (@($Caminho, '/setowner', '*S-1-5-32-544') + $Mais)
    if (-not (Test-DonoConfiavel $Caminho)) { Exit-ComErro 'BACKUP_OWNER' $(if ($script:Ingles) { "Could not make the administrators the owner of $Caminho. Nothing was changed." } else { "Não consegui pôr $Caminho em nome dos administradores. Nada foi alterado." }) `
            (Select-Texto 'A pasta precisa estar em um disco local NTFS. Outra opção é -BackupPath.' 'The folder must be on a local NTFS disk. Another option is -BackupPath.') }
}

# Grava e lê de volta: backup que não confere não vale.
function Save-Backup {
    param([string]$Arquivo, $Conteudo)
    Set-Content -LiteralPath $Arquivo -Value ($Conteudo | ConvertTo-Json -Depth 6) -Encoding UTF8
    $lido = Read-Json $Arquivo
    if (-not $lido -or @($lido.itens).Count -ne @($Conteudo.itens).Count) { Exit-ComErro 'BACKUP_MISMATCH' (Select-Texto 'O backup gravado não confere com o que foi lido. Nada foi alterado.' 'The saved backup does not match what was read. Nothing was changed.') `
            (Select-Texto 'Confira o espaço e a saúde do disco e rode de novo.' 'Check the disk space and health and run it again.') }
}

# Tira a foto, ou devolve a última se a máquina continua igual a ela.
function Save-Foto {
    param([object[]]$Avaliacao, [string]$Perfil, [switch]$Automatica)
    $itens = @($Avaliacao | ForEach-Object { $_.Valores })
    $assinar = { param($Lista) @($Lista | ForEach-Object { "$($_.controle)|$($_.tipo)|$($_.chave)|$($_.nome)|$($_.existia)|$($_.tipoAnterior)|$(@($_.valor) -join ',')" }) -join "`n" }
    $atual = Get-FotoAtual $Perfil
    if ($atual -and -not $atual.Aplicacoes) {
        $guardado = Read-Json (Join-Path $atual.Pasta 'valores.json')
        if ($guardado -and (& $assinar $guardado.itens) -ceq (& $assinar $itens)) { return @{ Nome = $atual.Nome; Pasta = $atual.Pasta; Nova = $false } }
    }
    $id = Get-NovoCarimbo $BackupPath '{0}'
    $pasta = Join-Path $BackupPath $id
    $null = New-Item -ItemType Directory -Path $pasta
    $null = Read-PoliticaSeguranca (Join-Path $pasta 'politica-local.inf')
    $null = Read-Auditoria (Join-Path $pasta 'auditoria.csv')
    Save-Backup (Join-Path $pasta 'valores.json') ([ordered]@{ armor = $script:Versao; itens = $itens })
    # Por último: pasta sem este arquivo é foto que não terminou, e ninguém a usa
    $dados = [ordered]@{ armor = $script:Versao; id = $id; maquina = $env:COMPUTERNAME; perfil = $Perfil; automatica = [bool]$Automatica; adesao = (Get-Adesao $Avaliacao).Pct; itens = $itens.Count }
    Save-Backup (Join-Path $pasta 'foto.json') $dados
    Protect-Backup $pasta '/T'
    Write-Registro 'BACKUP' 'info' (Select-Texto "Foto da máquina salva em $pasta" "Snapshot of the machine saved to $pasta") ([ordered]@{ result = 'success'; backup = $id; items = $itens.Count })
    return @{ Nome = $id; Pasta = $pasta; Nova = $true }
}

# "Low de 30/12/2026 10:02 (134 controles)"
function Format-Aplicacao {
    param($Aplicacao)
    $quando = Format-Carimbo $Aplicacao.Nome
    if (-not $Aplicacao.Estado) { return (Select-Texto "aplicação de $quando, que não consigo ler" "run of $quando, which cannot be read") }
    $niveis = @($Aplicacao.Estado.niveis | ForEach-Object { $script:NiveisIngles[$_] }) -join ', '
    $quantos = @($Aplicacao.Estado.itens | ForEach-Object { $_.controle } | Select-Object -Unique).Count
    return (Select-Texto "$niveis de $quando ($quantos controles)" "$niveis of $quando ($quantos controls)")
}

# "Check de 30/12/2026 09:10, adesão 61,0%"
function Format-Foto {
    param($Foto)
    $quando = Format-Carimbo $Foto.Nome
    if (-not $Foto.Dados) { return (Select-Texto "Backup de $quando, de uma versão anterior" "Backup of $quando, from an earlier version") }
    $adesao = if ($null -eq $Foto.Dados.adesao) { '' } else { ", $(Select-Texto 'adesão' 'compliance') $(Format-Pct $Foto.Dados.adesao)" }
    if ($Foto.Dados.automatica) { return "$(Select-Texto "Foto tirada pelo Apply de $quando" "Snapshot taken by Apply on $quando")$adesao" }
    return "$(Select-Texto "Check de $quando" "Check of $quando")$adesao"
}

# Para onde o Restore volta depois da aplicação que vem aí. Quem aplica em camadas precisa saber antes.
function Show-Volta {
    param([string]$Perfil)
    $foto = Get-FotoAtual $Perfil
    Write-Tela ''
    if (-not $foto) { Write-Tela (Select-Texto 'Você ainda não rodou o Check. Antes de mudar, tiro a foto da máquina e salvo o backup.' 'You have not run Check yet. Before any change, the snapshot of the machine is taken and the backup is saved.') -ForegroundColor Yellow; return }
    if (-not $foto.Aplicacoes) { Write-Tela "$(Select-Texto 'Se precisar desfazer, o Restore volta para' 'If you need to undo, Restore goes back to'): $(Format-Foto $foto)." -ForegroundColor Green; return }
    Write-Tela "$(Select-Texto 'O Restore volta para' 'Restore goes back to'): $(Format-Foto $foto)." -ForegroundColor Yellow
    Write-Tela (Select-Texto 'E desfaz junto o que já foi aplicado depois dele:' 'And it also undoes what was already applied after it:') -ForegroundColor Yellow
    foreach ($a in $foto.Aplicacoes) { Write-Tela "  $(Format-Aplicacao $a)" }
    Write-Tela (Select-Texto 'Para poder desfazer só esta camada, cancele, rode o Check e aplique de novo.' 'To be able to undo only this layer, cancel, run Check and apply again.')
}

# --- relatório em Excel -----------------------------------------------------------------------

# Um .xlsx é um zip com XML dentro. O tar.exe do Windows sabe gravar zip, então isto funciona sem o
# Excel instalado e em Constrained Language Mode. O Server 2016 e o 2012 R2 não têm tar.exe: lá o
# próprio script grava o zip, sem compactar.
$script:EstilosXlsx = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<numFmts count="2"><numFmt numFmtId="164" formatCode="0.0%"/><numFmt numFmtId="165" formatCode="+0.0%;-0.0%;0.0%"/></numFmts>
<fonts count="15">
<font><sz val="10"/><color rgb="FF141414"/><name val="Arial"/></font>
<font><b/><sz val="20"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>
<font><b/><sz val="26"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><sz val="9"/><color rgb="FF5F6B73"/><name val="Arial"/></font>
<font><b/><sz val="12"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF003B5C"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF2E6B34"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF6B5200"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF8F4700"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FFA3231A"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF4F5B63"/><name val="Arial"/></font>
<font><b/><sz val="10"/><color rgb="FF005A82"/><name val="Arial"/></font>
<font><sz val="9"/><color rgb="FF141414"/><name val="Courier New"/></font>
</fonts>
<fills count="12">
<fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF003B5C"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF0078AC"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF3F4F4"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFDFF0DF"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFFF3C4"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFDE0B8"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF7D5D1"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFE6E9EB"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD6EBF5"/><bgColor indexed="64"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFA9917"/><bgColor indexed="64"/></patternFill></fill>
</fills>
<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>
<border><left style="thin"><color rgb="FFD6D6D6"/></left><right style="thin"><color rgb="FFD6D6D6"/></right><top style="thin"><color rgb="FFD6D6D6"/></top><bottom style="thin"><color rgb="FFD6D6D6"/></bottom><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="29">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="2" fillId="2" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="0" fillId="11" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="top" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="7" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="1" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="7" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
<xf numFmtId="0" fontId="6" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center"/></xf>
<xf numFmtId="0" fontId="8" fillId="5" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="9" fillId="6" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="10" fillId="7" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="11" fillId="8" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="12" fillId="9" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="13" fillId="10" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="14" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="5" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="1" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="164" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="0" fontId="7" fillId="4" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center"/></xf>
<xf numFmtId="1" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center" wrapText="1" indent="1"/></xf>
<xf numFmtId="0" fontId="3" fillId="3" borderId="1" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="6" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="center" wrapText="1"/></xf>
<xf numFmtId="165" fontId="4" fillId="0" borderId="0" xfId="0" applyNumberFormat="1" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>
</cellXfs>
<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>
'@
$script:Rotulos = if ($script:Ingles) { $script:NiveisIngles } else { @{ baixo = 'Baixo'; medio = 'Médio'; alto = 'Alto'; critico = 'Crítico' } }
$script:EstiloDe = @{
    'Baixo' = 12; 'Médio' = 13; 'Alto' = 14; 'Crítico' = 15; 'Low' = 12; 'Medium' = 13; 'High' = 14; 'Critical' = 15
    'Aplicado' = 12; 'Restaurado' = 17; 'Já conforme' = 12; 'Não aplicado' = 14; 'Falhou' = 15; 'Não se aplica' = 16; 'Conferir à mão' = 16; 'Corrigir à mão' = 13
    'Uso observado' = 15; 'Confirmar antes' = 14; 'Não verificado' = 13; 'Nenhum sinal' = 12; 'Sem verificação automática' = 16; 'Sem risco conhecido' = 17
}
$script:Pareceres = @('Uso observado', 'Confirmar antes', 'Não verificado', 'Sem verificação automática', 'Nenhum sinal', 'Sem risco conhecido')
$script:Contas = @{}
$script:Colunas = @{
    Hora = @{ Titulo = (Select-Texto 'Hora' 'Time'); Largura = 9 }
    Acao = @{ Titulo = (Select-Texto 'Ação' 'Action'); Largura = 11 }
    Numero = @{ Titulo = (Select-Texto 'Número' 'Number'); Largura = 13 }
    Impacto = @{ Titulo = (Select-Texto 'Impacto' 'Impact'); Largura = 11 }
    Resultado = @{ Titulo = (Select-Texto 'Resultado' 'Result'); Largura = 16 }
    Parecer = @{ Titulo = (Select-Texto 'Parecer' 'Assessment'); Largura = 18 }
    Controle = @{ Titulo = (Select-Texto 'Controle' 'Control'); Largura = 50 }
    ValorAnterior = @{ Titulo = (Select-Texto 'Como estava' 'Before'); Largura = 28 }
    ValorAtual = @{ Titulo = (Select-Texto 'Como está' 'Now'); Largura = 28 }
    ValorRecomendado = @{ Titulo = (Select-Texto 'Valor recomendado' 'Recommended value'); Largura = 28 }
    PorQue = @{ Titulo = (Select-Texto 'Por quê' 'Reason'); Largura = 40 }
    RiscoConhecido = @{ Titulo = (Select-Texto 'O que pode quebrar' 'What may break'); Largura = 40 }
    Onde = @{ Titulo = (Select-Texto 'Onde' 'Where'); Largura = 46; Corta = $true }
    Secao = @{ Titulo = (Select-Texto 'Seção' 'Section'); Largura = 32; Corta = $true }
    Justificativa = @{ Titulo = (Select-Texto 'Por que este controle existe' 'Why this control exists'); Largura = 70; Corta = $true }
    Evidencia = @{ Titulo = (Select-Texto 'O que achei' 'What was found'); Largura = 46 }
    Recomendacao = @{ Titulo = (Select-Texto 'O que fazer' 'What to do'); Largura = 34 }
    Verificado = @{ Titulo = (Select-Texto 'O que procurei e não achei' 'Checked, nothing found'); Largura = 40; Corta = $true }
    NaoVerificado = @{ Titulo = (Select-Texto 'O que não consegui olhar' 'Could not check'); Largura = 34 }
}
$script:ColunasControles = 'Numero', 'Impacto', 'Resultado', 'Controle', 'ValorAtual', 'ValorRecomendado', 'PorQue', 'RiscoConhecido', 'Onde', 'Secao', 'Justificativa'
$script:ColunasPendentes = 'Numero', 'Impacto', 'Resultado', 'Controle', 'ValorAtual', 'ValorRecomendado', 'RiscoConhecido', 'PorQue'
$script:ColunasMudancas = 'Numero', 'Hora', 'Acao', 'Impacto', 'Resultado', 'Controle', 'ValorAnterior', 'ValorAtual', 'RiscoConhecido', 'PorQue', 'Onde'
$script:ColunasAnalise = 'Numero', 'Impacto', 'Parecer', 'Resultado', 'Controle', 'ValorAnterior', 'ValorRecomendado', 'RiscoConhecido', 'Evidencia', 'Recomendacao', 'NaoVerificado', 'Verificado', 'Hora'
$script:Dicas = @{
    'Uso observado' = (Select-Texto 'Exclua por enquanto, resolva a dependência e aplique depois.' 'Exclude it for now, solve the dependency and apply it later.')
    'Confirmar antes' = (Select-Texto 'Pergunte a quem usa. Se depender disso, exclua.' 'Ask whoever uses it. If they depend on it, exclude it.')
    'Não verificado' = (Select-Texto 'Não consegui olhar. Trate como risco em aberto.' 'It could not be checked. Treat it as an open risk.')
    'Nenhum sinal' = (Select-Texto 'Nada nesta máquina, no que deu para ver. O piloto confirma.' 'Nothing on this machine, as far as could be seen. The pilot confirms it.')
    'Sem verificação automática' = (Select-Texto 'O script não sabe verificar. Leia o risco conhecido e decida.' 'The script cannot check it. Read the known risk and decide.')
    'Sem risco conhecido' = (Select-Texto 'Pode aplicar.' 'It can be applied.')
}

function ConvertTo-TextoXml {
    param([string]$Texto)
    if ($Texto.Length -gt 30000) { $Texto = $Texto.Substring(0, 30000) }
    return $Texto -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uD800-\uDFFF\uFFFE\uFFFF]', '' -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;'
}

# Texto entra sempre como texto, nunca como fórmula, mesmo que comece com "=".
function Format-Celula {
    param([string]$Ref, [int]$Estilo, $Valor = $null, [string]$Formula = '')
    if ($null -eq $Valor) { return "<c r=""$Ref"" s=""$Estilo""/>" }
    if ($Valor -is [string]) { return "<c r=""$Ref"" s=""$Estilo"" t=""inlineStr""><is><t xml:space=""preserve"">$(ConvertTo-TextoXml $Valor)</t></is></c>" }
    $f = if ($Formula) { "<f>$(ConvertTo-TextoXml $Formula)</f>" } else { '' }
    return "<c r=""$Ref"" s=""$Estilo"">$f<v>$Valor</v></c>"
}

function Format-Linha {
    param([int]$Numero, [string[]]$Celulas, $Altura = 0)
    $a = if ($Altura) { " ht=""$Altura"" customHeight=""1""" } else { '' }
    return "<row r=""$Numero""$a>$($Celulas -join '')</row>"
}

function Format-Folha {
    param([string[]]$Linhas, [object[]]$Larguras, [string]$Cor, [string]$Vista, [string]$Depois = '')
    $n = 0
    $colunas = foreach ($l in $Larguras) { $n++; "<col min=""$n"" max=""$n"" width=""$l"" customWidth=""1""/>" }
    return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
    "<sheetPr><tabColor rgb=""FF$Cor""/><pageSetUpPr fitToPage=""1""/></sheetPr><sheetViews>$Vista</sheetViews><cols>$($colunas -join '')</cols><sheetData>$($Linhas -join '')</sheetData>$Depois" +
    '<pageMargins left="0.4" right="0.4" top="0.5" bottom="0.5" header="0.3" footer="0.3"/><pageSetup paperSize="9" orientation="landscape" fitToWidth="1" fitToHeight="0"/></worksheet>'
}

# Troca o SID pelo nome da conta, que é o que se lê.
function Format-Conta {
    param([string]$Texto)
    while ($Texto -match '\*(S-1-[\d-]+)') {
        $sid = $Matches[1]
        if (-not $script:Contas.ContainsKey($sid)) { $script:Contas[$sid] = Resolve-Conta $sid }
        $Texto = $Texto -replace "\*$sid(?![\d-])", ($script:Contas[$sid] -replace '\$', '$$$$')
    }
    return $Texto
}

# Tabela com filtro e cabeçalho fixo. O que não cabe na linha continua na célula.
function Format-FolhaTabela {
    param([object[]]$Linhas, [string[]]$Colunas, [string]$Cor, [string]$Vazia = (Select-Texto 'Nada por aqui.' 'Nothing here.'))
    $letras = 'ABCDEFGHIJKLMNOP'
    $ultima = $letras[$Colunas.Count - 1]
    $n = 1
    $i = -1
    $xml = @(Format-Linha 1 @(foreach ($c in $Colunas) { $i++; Format-Celula "$($letras[$i])1" 4 $script:Colunas[$c].Titulo }) 30)
    $xml += foreach ($l in $Linhas) {
        $n++
        $i = -1
        $alto = 1
        $celulas = foreach ($c in $Colunas) {
            $i++
            $corta = $script:Colunas[$c].ContainsKey('Corta')
            $valor = "$($l.$c)"
            if ($c -eq 'Impacto') { $valor = $script:Rotulos[$valor] }
            elseif ($c -like 'Valor*') { $valor = Format-Conta $valor }
            if (-not $corta) {
                $tamanho = $valor.Length * 1.15
                $quantas = ($tamanho - $tamanho % $script:Colunas[$c].Largura) / $script:Colunas[$c].Largura + 1
                if ($quantas -gt $alto) { $alto = $quantas }
            }
            $estilo = if ($c -eq 'Numero') { 6 } elseif ($c -in 'Impacto', 'Resultado', 'Parecer') { $script:EstiloDe[$valor] } elseif ($corta) { 5 } else { 25 }
            if ($c -in 'Resultado', 'Parecer') { $valor = Get-Nome $valor }
            Format-Celula "$($letras[$i])$n" $estilo $valor
        }
        Format-Linha $n $celulas $(if ($alto -gt 10) { 134 } else { 13 * $alto + 6 })
    }
    if ($n -eq 1) { $xml += Format-Linha 2 @(Format-Celula 'A2' 10 $Vazia) }
    $vista = '<sheetView showGridLines="0" workbookViewId="0"><pane xSplit="1" ySplit="1" topLeftCell="B2" activePane="bottomRight" state="frozen"/><selection pane="bottomRight" activeCell="B2" sqref="B2"/></sheetView>'
    return Format-Folha $xml @($Colunas | ForEach-Object { $script:Colunas[$_].Largura }) $Cor $vista "<autoFilter ref=""A1:$ultima$n""/>"
}

function Format-Titulo {
    param([string]$Titulo, [string]$Sub)
    Format-Linha 1 @(foreach ($c in 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I') { if ($c -eq 'B') { Format-Celula 'B1' 1 $Titulo } else { Format-Celula "${c}1" 1 } }) 36
    Format-Linha 2 @(foreach ($c in 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I') { if ($c -eq 'B') { Format-Celula 'B2' 2 $Sub } else { Format-Celula "${c}2" 2 } }) 22
    Format-Linha 3 @(foreach ($c in 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I') { Format-Celula "${c}3" 3 }) 4
}

# Linha com um rótulo na coluna B e um texto de C a H. Devolve a linha; a união vai em $script:Unioes.
function Format-LinhaTexto {
    param([int]$Numero, [string]$Rotulo, [int]$EstiloRotulo, [string]$Texto, [int]$EstiloTexto, [string]$De = 'C')
    $script:Unioes += "${De}${Numero}:H$Numero"
    $celulas = @(Format-Celula "B$Numero" $EstiloRotulo $Rotulo)
    if ($De -eq 'D') { $celulas += Format-Celula "C$Numero" 7 }
    $primeira = $true
    foreach ($c in 'C', 'D', 'E', 'F', 'G', 'H') {
        if ($c -lt $De) { continue }
        $celulas += if ($primeira) { Format-Celula "$c$Numero" $EstiloTexto $Texto } else { Format-Celula "$c$Numero" $EstiloTexto }
        $primeira = $false
    }
    $largura = if ($De -eq 'D') { 78 } else { 92 }
    $tamanho = $Texto.Length * 1.15
    return Format-Linha $Numero $celulas (13 * (($tamanho - $tamanho % $largura) / $largura + 1) + 6)
}

# A primeira aba, para quem só vai ler uma página: o que foi feito no dia, hora a hora, e como a máquina está agora.
function Format-ResumoDia {
    param([object[]]$Itens, [object[]]$Execucoes, [object[]]$Resumo, [bool]$Evoluiu, [object[]]$Falta, [object[]]$Analise, [string[]]$Sobre, [string]$Frase, [string]$Data)
    $script:Unioes = @()
    $resto = { param([int]$N, [int]$Estilo, [string[]]$Letras) foreach ($c in $Letras) { Format-Celula "$c$N" $Estilo } }
    $conta = { param($Lista, [string[]]$Valores) @($Lista | Where-Object { $Valores -contains $_.Resultado }).Count }
    $fracao = { param($Adesao) if ($null -eq $Adesao.Pct) { 0 } else { $Adesao.Pct / 100 } }
    $porNivel = @{}
    foreach ($r in $Resumo) { $porNivel[$r.Impacto] = $r }
    $xml = @(Format-Titulo (Select-Texto 'Relatório do hardening' 'Hardening report') "$env:COMPUTERNAME  |  $($Itens[0].Baseline)  |  $Data, $(Select-Texto 'até as' 'as of') $($Execucoes[-1].Hora)")
    $script:Unioes += 'B4:H4'
    $xml += Format-Linha 4 @(Format-Celula 'B4' 27 $Frase) $(if ($Frase.Length -gt 85) { 46 } else { 30 })

    # As contas por nível ficam abaixo da lista de execuções, que cresce ao longo do dia
    $topo = $Execucoes.Count + 13
    $total = $topo + 5
    # Com evolução a adesão ocupa as colunas G e H; sem ela, G e H viram uma só
    $col = if ($Evoluiu) { 'H' } else { 'G' }
    $tabela = @(Format-Linha $topo @(
            Format-Celula "B$topo" 4 (Select-Texto 'Impacto' 'Impact'); Format-Celula "C$topo" 26 (Select-Texto 'Controles' 'Controls'); Format-Celula "D$topo" 26 (Select-Texto 'Conformes' 'Compliant'); Format-Celula "E$topo" 26 (Select-Texto 'Falta atender' 'Still missing')
            Format-Celula "F$topo" 26 (Select-Texto 'Fora da conta' 'Not counted')
            if ($Evoluiu) { Format-Celula "G$topo" 26 (Select-Texto 'Como estava' 'Before'); Format-Celula "H$topo" 26 (Select-Texto 'Como está' 'Now') } else { Format-Celula "G$topo" 26 (Select-Texto 'Adesão' 'Compliance'); Format-Celula "H$topo" 26 }) 24)
    $n = $topo
    $soma = @{ C = 0; D = 0; F = 0 }
    $aba = Select-Texto 'Controles' 'Controls'
    $fim = $Itens.Count + 1
    foreach ($nivel in $script:Niveis) {
        $n++
        $meus = @($Itens | Where-Object { $_.Impacto -eq $nivel })
        $ok = & $conta $meus 'Aplicado', 'Já conforme'
        $fora = & $conta $meus 'Não se aplica', 'Conferir à mão'
        $soma.C += $meus.Count; $soma.D += $ok; $soma.F += $fora
        $valem = $meus.Count - $fora
        # SUMPRODUCT em vez de COUNTIFS: o OpenOffice não tem COUNTIFS
        $formula = { param($Um, $Outro) "SUMPRODUCT(($aba!`$B`$2:`$B`$$fim=`$B$n)*(($aba!`$C`$2:`$C`$$fim=""$(Get-Nome $Um)"")+($aba!`$C`$2:`$C`$$fim=""$(Get-Nome $Outro)"")))" }
        $rotulo = $script:Rotulos[$nivel]
        $celulas = @(
            Format-Celula "B$n" $script:EstiloDe[$rotulo] $rotulo
            Format-Celula "C$n" 7 $meus.Count "COUNTIF($aba!`$B`$2:`$B`$$fim,`$B$n)"
            Format-Celula "D$n" 7 $ok (& $formula 'Aplicado' 'Já conforme')
            Format-Celula "E$n" 7 ($valem - $ok) "C$n-D$n-F$n"
            Format-Celula "F$n" 7 $fora (& $formula 'Não se aplica' 'Conferir à mão')
            if ($Evoluiu) { Format-Celula "G$n" 8 (& $fracao $porNivel[$nivel].Antes) }
            Format-Celula "$col$n" 8 $(if ($valem) { $ok / $valem } else { 0 }) "IF(C$n=F$n,0,D$n/(C$n-F$n))"
            if (-not $Evoluiu) { Format-Celula "H$n" 8 }
        )
        $tabela += Format-Linha $n $celulas 20
    }
    $valem = $soma.C - $soma.F
    $geral = if ($valem) { $soma.D / $valem } else { 0 }
    $n = $total
    $somar = { param([string]$C) "SUM($C$($topo + 1):$C$($topo + 4))" }
    $tabela += Format-Linha $n @(
        Format-Celula "B$n" 23 'Total'; Format-Celula "C$n" 21 $soma.C (& $somar 'C'); Format-Celula "D$n" 21 $soma.D (& $somar 'D'); Format-Celula "E$n" 21 ($valem - $soma.D) (& $somar 'E')
        Format-Celula "F$n" 21 $soma.F (& $somar 'F')
        if ($Evoluiu) { Format-Celula "G$n" 22 (& $fracao $porNivel['todos'].Antes) }
        Format-Celula "$col$n" 22 $geral "IF(C$n=F$n,0,D$n/(C$n-F$n))"
        if (-not $Evoluiu) { Format-Celula "H$n" 22 }) 22
    if (-not $Evoluiu) { foreach ($i in $topo..$total) { $script:Unioes += "G${i}:H$i" } }

    $script:Unioes += 'D6:E6', 'F6:G6'
    if ($Evoluiu) {
        # O começo do dia é guardado com uma casa. Sem arredondar o de agora, igual a igual sairia "+0,0%".
        $estava = & $fracao $porNivel['todos'].Antes
        $xml += Format-Linha 5 @(Format-Celula 'B5' 10 (Select-Texto 'NO COMEÇO DO DIA' 'START OF THE DAY'); Format-Celula 'D5' 10 (Select-Texto 'AGORA' 'NOW'); Format-Celula 'F5' 10 (Select-Texto 'EVOLUÇÃO, EM PONTOS' 'CHANGE, IN POINTS')) 16
        $xml += Format-Linha 6 @(Format-Celula 'B6' 9 $estava "G$total"; Format-Celula 'D6' 9 $geral "H$total"; Format-Celula 'F6' 28 ((& $fracao $porNivel['todos'].Agora) - $estava) "ROUND(H$total,3)-G$total") 38
    }
    else {
        $xml += Format-Linha 5 @(Format-Celula 'B5' 10 (Select-Texto 'ADESÃO À BASELINE' 'BASELINE COMPLIANCE'); Format-Celula 'D5' 10 (Select-Texto 'CONFORMES' 'COMPLIANT'); Format-Celula 'F5' 10 (Select-Texto 'FALTA ATENDER' 'STILL MISSING')) 16
        $xml += Format-Linha 6 @(Format-Celula 'B6' 9 $geral "G$total"; Format-Celula 'D6' 24 $soma.D "D$total"; Format-Celula 'F6' 24 ($valem - $soma.D) "E$total") 38
    }

    $xml += Format-Linha 8 @(Format-Celula 'B8' 11 (Select-Texto 'O que foi feito no dia' 'What was done during the day')) 24
    $script:Unioes += 'C9:E9', 'F9:G9'
    $xml += Format-Linha 9 @(Format-Celula 'B9' 4 (Select-Texto 'Hora e ação' 'Time and action'); Format-Celula 'C9' 4 (Select-Texto 'O que aconteceu' 'What happened'); & $resto 9 4 'D', 'E'; Format-Celula 'F9' 26 (Select-Texto 'Adesão' 'Compliance'); & $resto 9 26 'G'; Format-Celula 'H9' 26 (Select-Texto 'Restore volta para' 'Restore goes back to')) 24
    $n = 9
    foreach ($e in $Execucoes) {
        $n++
        $script:Unioes += "C${n}:E$n", "F${n}:G$n"
        $alto = 1
        foreach ($par in @("$($e.Hora)  $($e.Acao)", 26), @("$($e.PorQue)", 40)) { $t = $par[0].Length * 1.15; $quantas = ($t - $t % $par[1]) / $par[1] + 1; if ($quantas -gt $alto) { $alto = $quantas } }
        $xml += Format-Linha $n @(Format-Celula "B$n" 6 "$($e.Hora)  $($e.Acao)"; Format-Celula "C$n" 25 $e.PorQue; & $resto $n 25 'D', 'E'; Format-Celula "F$n" 7 $e.Resultado; & $resto $n 7 'G'; Format-Celula "H$n" 7 $e.Backup) (13 * $alto + 8)
    }
    $n++
    $script:Unioes += "B${n}:H$n"
    $xml += Format-Linha $n @(Format-Celula "B$n" 20 (Select-Texto 'O Check mede a adesão e salva o backup. O Restore volta ao Check anterior ao Apply e desfaz tudo o que foi aplicado depois dele. Para poder desfazer só um nível, rode um Check antes de aplicar cada um.' 'Check measures compliance and saves the backup. Restore goes back to the Check before Apply and undoes everything applied after it. To be able to undo a single level, run Check before applying each one.')) 30

    $n = $topo - 1
    $xml += Format-Linha $n @(Format-Celula "B$n" 11 (Select-Texto 'Como a máquina está, por nível de impacto' 'How the machine is, by impact level')) 24
    $xml += $tabela
    $n = $total + 1
    $script:Unioes += "B${n}:H$n"
    $xml += Format-Linha $n @(Format-Celula "B$n" 20 (Select-Texto 'Impacto é o risco de quebrar algo ao aplicar. "Falta atender" inclui o que depende de um texto seu ou de GPO. "Fora da conta" é o que não existe nesta máquina ou precisa de conferência à mão.' 'Impact is the risk of breaking something when applied. "Still missing" includes what depends on a text of yours or on a GPO. "Not counted" is what does not exist on this machine or needs a manual check.')) 30
    if ($porNivel.ContainsKey('proprios')) {
        $n++
        $p = $porNivel['proprios']
        $texto = if ($Evoluiu) { Get-Evolucao $p.Antes $p.Agora } else { $p.Agora.Texto }
        $xml += Format-LinhaTexto $n (Select-Texto 'Controles próprios' 'Own controls') 6 $(if ($script:Ingles) { "$texto. They have their own count and sheet, and are not part of the figures above." } else { "$texto. Têm conta e aba separadas, e não entram nos números acima." }) 25
    }

    if ($Analise) {
        $n += 2
        $xml += Format-Linha $n @(Format-Celula "B$n" 11 (Select-Texto 'O que pode quebrar, pelo Analyze' 'What may break, from Analyze')) 24
        $n++
        $script:Unioes += "D${n}:H$n"
        $xml += Format-Linha $n @(Format-Celula "B$n" 4 (Select-Texto 'Parecer' 'Assessment'); Format-Celula "C$n" 26 (Select-Texto 'Controles' 'Controls'); Format-Celula "D$n" 4 (Select-Texto 'O que fazer' 'What to do'); & $resto $n 4 'E', 'F', 'G', 'H') 24
        foreach ($p in $script:Pareceres) {
            $n++
            $script:Unioes += "D${n}:H$n"
            $xml += Format-Linha $n @(Format-Celula "B$n" $script:EstiloDe[$p] (Get-Nome $p); Format-Celula "C$n" 7 @($Analise | Where-Object { $_.Parecer -eq $p }).Count "COUNTIF('$(Select-Texto 'Análise' 'Analysis')'!`$C`$2:`$C`$$($Analise.Count + 1),B$n)"; Format-Celula "D$n" 25 $script:Dicas[$p]; & $resto $n 25 'E', 'F', 'G', 'H') 30
        }
        # O que já foi aplicado não precisa mais de sugestão
        foreach ($s in @{ Parecer = 'Uso observado'; Texto = (Select-Texto 'Deve quebrar, exclua' 'Likely to break, exclude'); Antes = '-Exclude ' }, @{ Parecer = 'Confirmar antes'; Texto = (Select-Texto 'Você decide se exclui' 'Your call to exclude'); Antes = '' }) {
            $ids = @($Analise | Where-Object { $_.Parecer -eq $s.Parecer -and $_.Resultado -ne 'Aplicado' } | ForEach-Object { $_.Numero })
            if ($ids) { $n++; $xml += Format-LinhaTexto $n $s.Texto 6 "$($s.Antes)$($ids -join ',')" 18 }
        }
        $n++
        $script:Unioes += "B${n}:H$n"
        $xml += Format-Linha $n @(Format-Celula "B$n" 20 (Select-Texto 'Nenhum sinal não é garantia: o que só roda no fim do mês pode não aparecer aqui. Faça o piloto antes de expandir.' 'No sign of use is no guarantee: what only runs at month end may not show up here. Run a pilot before rolling out.')) 30
    }

    $n += 2
    $xml += Format-Linha $n @(Format-Celula "B$n" 11 (Select-Texto 'O que ainda dá para aplicar' 'What can still be applied')) 24
    $n++
    if ($Falta) {
        $script:Unioes += "D${n}:H$n"
        $xml += Format-Linha $n @(Format-Celula "B$n" 4 (Select-Texto 'Impacto' 'Impact'); Format-Celula "C$n" 26 (Select-Texto 'Pendentes' 'Pending'); Format-Celula "D$n" 4 (Select-Texto 'Comando: aplica só os pendentes do nível' 'Command: applies only what is pending in the level'); & $resto $n 4 'E', 'F', 'G', 'H') 24
        foreach ($f in $Falta) {
            $n++
            $script:Unioes += "D${n}:H$n"
            $rotulo = $script:Rotulos[$f.Nivel]
            $xml += Format-Linha $n @(Format-Celula "B$n" $script:EstiloDe[$rotulo] $rotulo; Format-Celula "C$n" 7 $f.Quantos; Format-Celula "D$n" 18 $f.Comando; & $resto $n 18 'E', 'F', 'G', 'H') 42
        }
    }
    else { $xml += Format-Linha $n @(Format-Celula "B$n" 19 (Select-Texto 'Nada pendente.' 'Nothing pending.')) 18 }
    $n += 2
    $xml += Format-Linha $n @(Format-Celula "B$n" 11 (Select-Texto 'Sobre este relatório' 'About this report')) 24
    foreach ($s in $Sobre) { $n++; $p = $s -split '\|', 2; $xml += Format-LinhaTexto $n $p[0] 6 $p[1] 25 }
    $n += 2
    $xml += Format-Linha $n @(Format-Celula "B$n" 11 (Select-Texto 'Como ler o resultado' 'How to read the result')) 24
    $legenda = [ordered]@{
        'Já conforme' = (Select-Texto 'A máquina já atendia ao controle.' 'The machine already met the control.')
        'Aplicado' = (Select-Texto 'Ajustado hoje pelo ArmorW, e continua valendo na última leitura.' 'Adjusted today by ArmorW, and still in effect at the last reading.')
        'Restaurado' = (Select-Texto 'Voltou ao valor que estava no backup.' 'Back to the value saved in the backup.')
        'Não aplicado' = (Select-Texto 'Ainda não atende. A aba Pendentes diz o motivo.' 'Not met yet. The Pending sheet gives the reason.')
        'Falhou' = (Select-Texto 'Tentei e não ficou. O motivo está na coluna Por quê e no execution.log.' 'Tried, but it did not stay. The reason is in the Reason column and in execution.log.')
        'Não se aplica' = (Select-Texto 'O recurso não existe nesta máquina.' 'The feature does not exist on this machine.')
        'Corrigir à mão' = (Select-Texto 'Não atende, e o ArmorW só aponta. A aba Pendentes diz como resolver.' 'Not met, and ArmorW only points it out. The Pending sheet says how to fix it.')
        'Conferir à mão' = (Select-Texto 'O ArmorW não sabe conferir. A aba Controles diz onde olhar.' 'ArmorW cannot check it. The Controls sheet says where to look.')
    }
    foreach ($nome in $legenda.Keys) {
        if (-not (& $conta $Itens $nome)) { continue }
        $n++; $xml += Format-LinhaTexto $n (Get-Nome $nome) $script:EstiloDe[$nome] $legenda[$nome] 25
    }
    $unioes = @($script:Unioes | ForEach-Object { "<mergeCell ref=""$_""/>" })
    $barra = "<conditionalFormatting sqref=""${col}$($topo + 1):${col}$total""><cfRule type=""dataBar"" priority=""1""><dataBar><cfvo type=""num"" val=""0""/><cfvo type=""num"" val=""1""/><color rgb=""FF8CC6E0""/></dataBar></cfRule></conditionalFormatting>"
    return Format-Folha $xml @(2.5, 27, 14, 14, 14, 14, 18, 18, 2.5) '003B5C' '<sheetView showGridLines="0" tabSelected="1" workbookViewId="0"/>' "<mergeCells count=""$($unioes.Count)"">$($unioes -join '')</mergeCells>$barra"
}

function Get-Tar {
    $tar = Join-Path $env:SystemRoot 'System32\tar.exe'
    if (Test-Path -LiteralPath $tar) { return $tar }
    return ''
}

# Grava um zip sem compactar, byte a byte: cada arquivo com o seu CRC-32 e, no fim, o índice.
function Save-Zip {
    param([string]$Pasta, [string[]]$Nomes, [string]$Destino)
    $emBytes = if ($PSVersionTable.PSVersion.Major -ge 6) { @{ AsByteStream = $true } } else { @{ Encoding = 'Byte' } }
    # Pares de valor e quantos bytes ele ocupa, do menos para o mais significativo
    $campos = { param([long[]]$Pares) for ($i = 0; $i -lt $Pares.Count; $i += 2) { $v = $Pares[$i]; for ($b = 0; $b -lt $Pares[$i + 1]; $b++) { [byte]($v -band 255); $v = $v -shr 8 } } }
    $tabela = [long[]]@(foreach ($n in 0..255) { $c = [long]$n; foreach ($k in 1..8) { $c = if ($c -band 1) { 3988292384L -bxor ($c -shr 1) } else { $c -shr 1 } }; $c })
    $indice = @(); $onde = [long]0
    Set-Content -LiteralPath $Destino -Value ([byte[]]@()) @emBytes
    foreach ($nome in $Nomes) {
        $dados = [byte[]](Get-Content -LiteralPath (Join-Path $Pasta $nome) -ReadCount 0 @emBytes)
        $crc = 4294967295L
        foreach ($b in $dados) { $crc = $tabela[($crc -bxor $b) -band 255] -bxor ($crc -shr 8) }
        $crc = $crc -bxor 4294967295L
        $letras = [byte[]][char[]]$nome
        # versão, opções, método (0: sem compactar), hora, data (1/1/1980), CRC, dois tamanhos, tamanho do nome, extras
        $comum = 20, 2, 0, 2, 0, 2, 0, 2, 33, 2, $crc, 4, $dados.Count, 4, $dados.Count, 4, $letras.Count, 2, 0, 2
        $cabeca = [byte[]](@(& $campos (@(0x04034b50, 4) + $comum)) + $letras)
        Add-Content -LiteralPath $Destino -Value $cabeca @emBytes
        Add-Content -LiteralPath $Destino -Value $dados @emBytes
        $indice += @(& $campos (@(0x02014b50, 4, 20, 2) + $comum + @(0, 2, 0, 2, 0, 2, 0, 4, $onde, 4))) + $letras
        $onde += $cabeca.Count + $dados.Count
    }
    $indice += @(& $campos @(0x06054b50, 4, 0, 2, 0, 2, $Nomes.Count, 2, $Nomes.Count, 2, $indice.Count, 4, $onde, 4, 0, 2))
    Add-Content -LiteralPath $Destino -Value ([byte[]]$indice) @emBytes
}

function Save-Planilha {
    param([object[]]$Folhas, [string]$Destino)
    $pasta = Join-Path (Get-PastaTrabalho) 'xlsx'
    foreach ($p in $pasta, "$pasta\_rels", "$pasta\xl", "$pasta\xl\_rels", "$pasta\xl\worksheets") { if (-not (Test-Path -LiteralPath $p)) { $null = New-Item -ItemType Directory -Path $p } }
    $xml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    $rel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
    $pacote = 'http://schemas.openxmlformats.org/package/2006'
    $tipo = 'application/vnd.openxmlformats-officedocument.spreadsheetml'
    $n = 0
    $tipos = ''; $ligas = ''; $abas = ''; $nomes = ''
    $arquivos = [ordered]@{}
    foreach ($f in $Folhas) {
        $n++
        $tipos += "<Override PartName=""/xl/worksheets/sheet$n.xml"" ContentType=""$tipo.worksheet+xml""/>"
        $ligas += "<Relationship Id=""rId$n"" Type=""$rel/worksheet"" Target=""worksheets/sheet$n.xml""/>"
        $abas += "<sheet name=""$($f.Nome)"" sheetId=""$n"" r:id=""rId$n""/>"
        if ($n -gt 1) { $nomes += "<definedName name=""_xlnm.Print_Titles"" localSheetId=""$($n - 1)"">'$($f.Nome)'!`$1:`$1</definedName>" }
        $arquivos["xl/worksheets/sheet$n.xml"] = $f.Xml
    }
    $arquivos['[Content_Types].xml'] = "$xml<Types xmlns=""$pacote/content-types""><Default Extension=""rels"" ContentType=""application/vnd.openxmlformats-package.relationships+xml""/><Default Extension=""xml"" ContentType=""application/xml""/><Override PartName=""/xl/workbook.xml"" ContentType=""$tipo.sheet.main+xml""/><Override PartName=""/xl/styles.xml"" ContentType=""$tipo.styles+xml""/>$tipos</Types>"
    $arquivos['_rels/.rels'] = "$xml<Relationships xmlns=""$pacote/relationships""><Relationship Id=""rId1"" Type=""$rel/officeDocument"" Target=""xl/workbook.xml""/></Relationships>"
    $arquivos['xl/workbook.xml'] = "$xml<workbook xmlns=""http://schemas.openxmlformats.org/spreadsheetml/2006/main"" xmlns:r=""$rel""><sheets>$abas</sheets><definedNames>$nomes</definedNames><calcPr calcId=""191029"" fullCalcOnLoad=""1""/></workbook>"
    $arquivos['xl/_rels/workbook.xml.rels'] = "$xml<Relationships xmlns=""$pacote/relationships"">$ligas<Relationship Id=""rId99"" Type=""$rel/styles"" Target=""styles.xml""/></Relationships>"
    $arquivos['xl/styles.xml'] = $script:EstilosXlsx
    foreach ($a in $arquivos.Keys) { Set-Content -LiteralPath (Join-Path $pasta $a) -Value $arquivos[$a] -Encoding UTF8 }
    $tar = Get-Tar
    if ($tar) {
        $r = Invoke-Nativo $tar (@('-c', '--format', 'zip', '-f', $Destino, '-C', $pasta) + @($arquivos.Keys))
        if ($r.Codigo -ne 0) { throw "tar.exe $($r.Codigo): $($r.Saida -join ' ')" }
    }
    else { Save-Zip $pasta @($arquivos.Keys) $Destino }
    Remove-Item -LiteralPath $pasta -Recurse -Force
    if (-not (Test-Path -LiteralPath $Destino)) { throw (Select-Texto 'o arquivo não foi gravado' 'the file was not written') }
}

# Só para o CSV: por dentro as linhas têm nomes em português; em inglês, trocam as colunas e os valores fixos.
$script:ColunasIngles = @{
    Aba = 'Sheet'; Hora = 'Time'; Acao = 'Action'
    Data = 'Date'; Maquina = 'Machine'; Baseline = 'Baseline'; Numero = 'Number'; Secao = 'Section'; Controle = 'Control'; Impacto = 'Impact'; Resultado = 'Result'
    Onde = 'Where'; ValorAnterior = 'ValueBefore'; ValorAtual = 'ValueNow'; ValorRecomendado = 'RecommendedValue'; PorQue = 'Reason'; Justificativa = 'Rationale'
    RiscoConhecido = 'KnownRisk'; Backup = 'Backup'; Parecer = 'Assessment'; Evidencia = 'Evidence'; NaoVerificado = 'NotChecked'; Verificado = 'Checked'; Recomendacao = 'Recommendation'
}
function ConvertTo-LinhaCsv {
    param([object[]]$Linhas)
    if (-not $script:Ingles) { return $Linhas }
    foreach ($l in $Linhas) {
        $nova = [ordered]@{}
        foreach ($p in $l.PSObject.Properties) { $nova[$script:ColunasIngles[$p.Name]] = if ($p.Name -in 'Aba', 'Numero', 'Impacto', 'Resultado', 'Parecer') { Get-Nome $p.Value } else { $p.Value } }
        New-Object PSObject -Property $nova
    }
}

# Monta o Excel ao lado e só então troca o do dia: se ele estiver aberto, o antigo continua inteiro. Se o Excel não
# puder ser montado, as mesmas linhas saem em CSV. Devolve o arquivo gravado, ou vazio se nenhum foi.
function Save-Relatorio {
    param([object[]]$Linhas, [string]$Destino, [scriptblock]$Montar)
    $novo = Join-Path (Get-PastaTrabalho) 'ArmorW-relatorio.xlsx'
    $csv = $Destino -replace '\.xlsx$', '.csv'
    $montou = $true
    try { Save-Planilha @(& $Montar) $novo }
    catch {
        $montou = $false
        Remove-Item -LiteralPath (Join-Path (Get-PastaTrabalho) 'xlsx') -Recurse -Force -ErrorAction SilentlyContinue
        $causa = Get-CausaErro $_
        $texto = "$(Select-Texto 'Não consegui montar o Excel; o relatório saiu em CSV' 'Could not build the Excel file; the report was saved as CSV'): $($causa.Motivo)"
        Write-Registro 'REPORT' 'aviso' $texto ([ordered]@{ result = 'failure'; error = $causa.Codigo; reason = $causa.Motivo; fix = $causa.Solucao; where = $causa.Onde; detail = $causa.Detalhe })
        Write-Tela "$texto $($causa.Detalhe)" -ForegroundColor Yellow
    }
    try {
        if (-not $montou) { ConvertTo-LinhaCsv $Linhas | Export-Csv -LiteralPath $csv -Delimiter ';' -NoTypeInformation -Encoding UTF8; return $csv }
        Move-Item -LiteralPath $novo -Destination $Destino -Force
    }
    catch {
        $causa = Get-CausaErro $_
        $arquivo = if ($montou) { $Destino } else { $csv }
        $motivo = if ($causa.Codigo -eq 'FILE_IN_USE') { Select-Texto "$arquivo está aberto em outro programa e não foi atualizado." "$arquivo is open in another program and was not updated." }
        else { Select-Texto "$arquivo não foi atualizado: $($causa.Motivo)" "$arquivo was not updated: $($causa.Motivo)" }
        $solucao = Select-Texto 'Nada se perdeu: esta execução está guardada. Feche o Excel e rode o Check, que ela entra no relatório.' 'Nothing was lost: this run is saved. Close Excel and run Check, and it will be added to the report.'
        Write-Registro 'REPORT' 'aviso' $motivo ([ordered]@{ result = 'failure'; error = $causa.Codigo; reason = $causa.Motivo; fix = $solucao; where = $causa.Onde; detail = $causa.Detalhe })
        if ($Silent) { $script:Mensagens += "$($causa.Codigo): $motivo $solucao" } else { Write-Tela "$motivo $solucao" -ForegroundColor Yellow }
        if (Test-Path -LiteralPath $novo) { Remove-Item -LiteralPath $novo -Force }
        return ''
    }
    # O CSV de uma tentativa anterior do mesmo dia ficou para trás
    Remove-Item -LiteralPath $csv -Force -ErrorAction SilentlyContinue
    return $Destino
}

# --- modelo de GPO ------------------------------------------------------------------------------

# Os nomes que aparecem no Editor de Gerenciamento de Política de Grupo em inglês; em outro idioma, a constante serve de busca.
$script:NomesGpo = @{
    PasswordHistorySize = 'Enforce password history'; MaximumPasswordAge = 'Maximum password age'; MinimumPasswordAge = 'Minimum password age'; MinimumPasswordLength = 'Minimum password length'
    PasswordComplexity = 'Password must meet complexity requirements'; ClearTextPassword = 'Store passwords using reversible encryption'
    LockoutDuration = 'Account lockout duration'; LockoutBadCount = 'Account lockout threshold'; ResetLockoutCount = 'Reset account lockout counter after'; AllowAdministratorLockout = 'Allow Administrator account lockout'
    NewAdministratorName = 'Accounts: Rename administrator account'; NewGuestName = 'Accounts: Rename guest account'; EnableGuestAccount = 'Accounts: Guest account status'
    LSAAnonymousNameLookup = 'Network access: Allow anonymous SID/Name translation'; ForceLogoffWhenHourExpire = 'Network security: Force logoff when logon hours expire'
    SeAssignPrimaryTokenPrivilege = 'Replace a process level token'; SeAuditPrivilege = 'Generate security audits'; SeBackupPrivilege = 'Back up files and directories'
    SeCreateGlobalPrivilege = 'Create global objects'; SeCreatePagefilePrivilege = 'Create a pagefile'; SeCreatePermanentPrivilege = 'Create permanent shared objects'
    SeCreateSymbolicLinkPrivilege = 'Create symbolic links'; SeCreateTokenPrivilege = 'Create a token object'; SeDebugPrivilege = 'Debug programs'
    SeDenyBatchLogonRight = 'Deny log on as a batch job'; SeDenyInteractiveLogonRight = 'Deny log on locally'; SeDenyNetworkLogonRight = 'Deny access to this computer from the network'
    SeDenyRemoteInteractiveLogonRight = 'Deny log on through Remote Desktop Services'; SeDenyServiceLogonRight = 'Deny log on as a service'; SeEnableDelegationPrivilege = 'Enable computer and user accounts to be trusted for delegation'
    SeImpersonatePrivilege = 'Impersonate a client after authentication'; SeIncreaseBasePriorityPrivilege = 'Increase scheduling priority'; SeIncreaseQuotaPrivilege = 'Adjust memory quotas for a process'
    SeInteractiveLogonRight = 'Allow log on locally'; SeLoadDriverPrivilege = 'Load and unload device drivers'; SeLockMemoryPrivilege = 'Lock pages in memory'
    SeMachineAccountPrivilege = 'Add workstations to domain'; SeManageVolumePrivilege = 'Perform volume maintenance tasks'; SeNetworkLogonRight = 'Access this computer from the network'
    SeProfileSingleProcessPrivilege = 'Profile single process'; SeRelabelPrivilege = 'Modify an object label'; SeRemoteInteractiveLogonRight = 'Allow log on through Remote Desktop Services'
    SeRemoteShutdownPrivilege = 'Force shutdown from a remote system'; SeRestorePrivilege = 'Restore files and directories'; SeSecurityPrivilege = 'Manage auditing and security log'
    SeShutdownPrivilege = 'Shut down the system'; SeSyncAgentPrivilege = 'Synchronize directory service data'; SeSystemEnvironmentPrivilege = 'Modify firmware environment values'
    SeSystemProfilePrivilege = 'Profile system performance'; SeSystemtimePrivilege = 'Change the system time'; SeTakeOwnershipPrivilege = 'Take ownership of files or other objects'
    SeTcbPrivilege = 'Act as part of the operating system'; SeTimeZonePrivilege = 'Change the time zone'; SeTrustedCredManAccessPrivilege = 'Access Credential Manager as a trusted caller'
}

function Format-Atributo {
    param([string]$Texto)
    return (ConvertTo-TextoXml $Texto) -replace '"', '&quot;'
}

# Um item do controle, com o caminho no editor, o nome da política e o valor.
function Format-ItemGpo {
    param($Controle, $Item)
    $politicas = Select-Texto 'Configuração do Computador > Políticas > Configurações do Windows > Configurações de Segurança' 'Computer Configuration > Policies > Windows Settings > Security Settings'
    $campos = [ordered]@{}
    if ($Controle.tipo -eq 'sistema') {
        $area = 'SecurityOption'
        $caminho = if ($Item.chave -match 'Password(?!.*Name)') { "$politicas > $(Select-Texto 'Políticas de Conta > Política de Senha' 'Account Policies > Password Policy')" }
        elseif ($Item.chave -match 'Lockout') { "$politicas > $(Select-Texto 'Políticas de Conta > Política de Bloqueio de Conta' 'Account Policies > Account Lockout Policy')" }
        else { "$politicas > $(Select-Texto 'Políticas Locais > Opções de Segurança' 'Local Policies > Security Options')" }
        if ($Item.chave -match 'Password|Lockout') { $area = 'AccountPolicy' }
        $campos.Policy = $script:NomesGpo[$Item.chave]; $campos.TemplateKey = $Item.chave; $campos.Value = $Item.valor
    }
    elseif ($Controle.tipo -eq 'direito') {
        $area = 'UserRight'
        $caminho = "$politicas > $(Select-Texto 'Políticas Locais > Atribuição de Direitos de Usuário' 'Local Policies > User Rights Assignment')"
        $campos.Policy = $script:NomesGpo[$Item.privilegio]; $campos.TemplateKey = $Item.privilegio
        $campos.Accounts = @($Item.sids | ForEach-Object { Resolve-Conta $_ }) -join '; '; $campos.Sids = @($Item.sids) -join ','
        $campos.Note = if ($Item.modo -eq 'inclui') { Select-Texto 'Some estas contas às que já estão na política.' 'Add these accounts to the ones already in the policy.' }
        elseif (-not $Item.sids) { Select-Texto 'Defina a política e deixe a lista vazia.' 'Define the policy and leave the list empty.' }
        else { Select-Texto 'A lista substitui a atual. Acrescente as contas de serviço que precisam do direito.' 'The list replaces the current one. Add the service accounts that need this right.' }
    }
    elseif ($Controle.tipo -eq 'auditoria') {
        $area = 'AdvancedAudit'
        $caminho = "$politicas > $(Select-Texto 'Configuração Avançada de Política de Auditoria > Políticas de Auditoria' 'Advanced Audit Policy Configuration > Audit Policies')"
        $campos.Policy = $Item.nome; $campos.Guid = $Item.guid; $campos.Value = Format-Auditoria $Item.valor
    }
    elseif ($Controle.tipo -eq 'registro' -and $Item.nome -eq 'Start' -and $Item.chave -match '\\Services\\([^\\]+)$') {
        $area = 'SystemService'
        $servico = $Matches[1]
        $caminho = "$politicas > $(Select-Texto 'Serviços do Sistema' 'System Services')"
        $campos.Service = $servico; $campos.Startup = @{ '2' = 'Automatic'; '3' = 'Manual'; '4' = 'Disabled' }["$($Item.valor)"]
    }
    else {
        $area = 'Registry'
        $valor = $Item.valor
        if ($Controle.tipo -eq 'registro') { $chave = $Item.chave; $nome = $Item.nome; $tipo = $Item.tipo }
        else {
            # O log clássico guarda o tamanho em Services\EventLog; os outros, em WINEVT\Channels
            $chave = if ($Item.log -match '/') { "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\$($Item.log)" } else { "HKLM\SYSTEM\CurrentControlSet\Services\EventLog\$($Item.log)" }
            $nome = 'MaxSize'; $tipo = 'REG_DWORD'
        }
        $colmeia, $resto = $chave -split '\\', 2
        if ($colmeia -eq 'HKU') { $resto = $resto -replace '^\*\\' }
        $caminho = if ($colmeia -eq 'HKU') { Select-Texto 'Configuração do Usuário > Preferências > Configurações do Windows > Registro' 'User Configuration > Preferences > Windows Settings > Registry' } else { Select-Texto 'Configuração do Computador > Preferências > Configurações do Windows > Registro' 'Computer Configuration > Preferences > Windows Settings > Registry' }
        $campos.Action = if ((Get-Campo $Item 'op') -eq 'ausente') { 'Delete' } else { 'Update' }
        $campos.Hive = @{ HKLM = 'HKEY_LOCAL_MACHINE'; HKU = 'HKEY_CURRENT_USER'; HKCU = 'HKEY_CURRENT_USER' }[$colmeia]; $campos.Key = $resto; $campos.Name = $nome
        if ($campos.Action -eq 'Update') { $campos.Type = $tipo; $campos.Value = @($valor) -join ',' }
    }
    $parametro = Get-Campo $Item 'parametro'
    if ($parametro) {
        $campos.Value = "$(Get-Campo $script:Contexto.Parametros $parametro)"
        if (-not $campos.Value) { $campos.Note = Select-Texto 'Escolha o texto do seu ambiente.' 'Choose the text for your environment.' }
    }
    $linhas = foreach ($c in $campos.Keys) { "        <$c>$(ConvertTo-TextoXml "$($campos[$c])")</$c>" }
    return @("      <Setting area=""$area"">", "        <Editor>$(ConvertTo-TextoXml $caminho)</Editor>") + $linhas + '      </Setting>'
}

# Guia para montar a GPO, não um arquivo que o Import-GPO aceite. Entram todos os controles da seleção, também
# os que esta máquina já atende: a GPO vai valer para outras, que podem não atender.
function Export-ModeloGpo {
    param([object[]]$Avaliacao, $Catalogo)
    $destino = Join-Path $BackupPath "$(Get-Date $script:Comeco -Format 'yyyyMMdd-HHmmss')-GPO.xml"
    $usar = @($Avaliacao | Where-Object { $_.Situacao -ne 'Conferir à mão' })
    $sobre = @(
        (Select-Texto 'Guia de referência para criar uma GPO com os controles escolhidos no ArmorW: hardening customizado, com base no CIS.' 'Reference guide to create a GPO with the controls chosen in ArmorW: customized hardening, based on CIS.')
        (Select-Texto 'Não é um backup de GPO: o Import-GPO não lê este arquivo. Crie a GPO no Gerenciamento de Política de Grupo e siga o campo Editor de cada item.' 'This is not a GPO backup: Import-GPO does not read this file. Create the GPO in Group Policy Management and follow the Editor field of each item.')
        (Select-Texto 'Quando o item de registro também existir em Modelos Administrativos, prefira o modelo: ele sai junto com a GPO, e a preferência de registro deixa o valor na máquina.' 'When a registry item also exists in Administrative Templates, prefer the template: it goes away with the GPO, while a registry preference leaves the value on the machine.')
        (Select-Texto 'Em homologação: vincule primeiro a uma OU de teste.' 'Under testing: link it to a test OU first.')
    )
    $xml = @('<?xml version="1.0" encoding="utf-8"?>')
    $xml += "<GpoGuide tool=""ArmorW"" version=""$script:Versao"" generated=""$(Get-Date -Format 's')"" system=""$(Format-Atributo $Catalogo.nome)"" controls=""$($usar.Count)"">"
    $xml += '  <About>'
    $xml += foreach ($s in $sobre) { "    <Note>$(ConvertTo-TextoXml $s)</Note>" }
    $xml += '  </About>'
    $xml += foreach ($a in $usar) {
        $c = $a.Controle
        $estado = switch ($a.Situacao) { 'Conforme' { 'AlreadyCompliant' } 'Não se aplica' { 'NotApplicable' } default { 'Pending' } }
        "  <Control id=""$($c.id)"" impact=""$($script:NiveisIngles[$c.nivel])"" thisMachine=""$estado""$(if ($c.escopo -eq 'dominio') { ' link="DomainRoot"' })>"
        "    <Section>$(ConvertTo-TextoXml $c.secao)</Section>"
        "    <Title>$(ConvertTo-TextoXml $c.titulo)</Title>"
        "    <Why>$(ConvertTo-TextoXml $c.justificativa)</Why>"
        if ($c.motivo) { "    <MayBreak>$(ConvertTo-TextoXml $c.motivo)</MayBreak>" }
        if ($c.mao) { "    <Manual>$(ConvertTo-TextoXml $c.mao)</Manual>" }
        else { '    <Settings>'; foreach ($i in $c.itens) { Format-ItemGpo $c $i }; '    </Settings>' }
        '  </Control>'
    }
    $xml += '</GpoGuide>'
    Set-Content -LiteralPath $destino -Value $xml -Encoding UTF8
    $script:Saida.gpo = $destino
    Write-Registro 'GPO' 'info' $(if ($script:Ingles) { "GPO guide saved with $($usar.Count) control(s): $destino" } else { "Modelo de GPO gravado com $($usar.Count) controle(s): $destino" }) ([ordered]@{ result = 'success'; controls = $usar.Count; file = $destino })
    Write-Tela $(if ($script:Ingles) { "GPO guide ($($usar.Count) controls): $destino" } else { "Modelo de GPO ($($usar.Count) controles): $destino" }) -ForegroundColor Cyan
    Write-Tela (Select-Texto '  É um guia para criar a GPO à mão ou com ajuda de uma IA. O Import-GPO não lê este arquivo.' '  It is a guide to create the GPO by hand or with the help of an AI. Import-GPO does not read this file.')
}

function Confirm-ModeloGpo {
    if ($ExportGpo) { return $true }
    if (-not $script:Interativo) { return $false }
    Write-Tela ''
    return "$(Read-Host (Select-Texto 'Gerar também um modelo de GPO em XML com estes controles? (s/N)' 'Also create a GPO guide in XML with these controls? (y/N)'))".Trim() -match '^[sy]'
}

# --- análise do que pode quebrar --------------------------------------------------------------

# Onde o controle mexe: chave\nome, privilégio, subcategoria de auditoria ou item da política.
function Get-Onde {
    param($Item)
    if (Test-Campo $Item 'privilegio') { return $Item.privilegio }
    if (Test-Campo $Item 'guid') { return $(if ($script:Ingles) { "Audit: $($Item.nome)" } else { "Auditoria: $($Item.nome)" }) }
    if (Test-Campo $Item 'log') { return $(if ($script:Ingles) { "Log size: $($Item.log)" } else { "Tamanho do log: $($Item.log)" }) }
    if (Test-Campo $Item 'nome') { return "$($Item.chave)\$($Item.nome)" }
    return $Item.chave
}

function Format-Lista {
    param([object[]]$Itens, [int]$Maximo = 5)
    $unicos = @($Itens | Where-Object { "$_" } | ForEach-Object { "$_" } | Select-Object -Unique)
    $texto = @($unicos | Select-Object -First $Maximo) -join ', '
    if ($unicos.Count -gt $Maximo) { $texto = $(if ($script:Ingles) { "$texto and $($unicos.Count - $Maximo) more" } else { "$texto e mais $($unicos.Count - $Maximo)" }) }
    return $texto
}

# O filtro roda dentro do serviço de log. #DESDE# vira o período pedido em -Days.
function Read-Evento {
    param([string]$Log, [string]$Filtro, [int]$Maximo = 500)
    $primeiro = @(Get-WinEvent -LogName $Log -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue)
    if ($primeiro -and $primeiro[0].TimeCreated -gt (Get-Date).AddDays(-$Days)) { $script:Nota = $(if ($script:Ingles) { "the $Log log only goes back to $(Get-Date $primeiro[0].TimeCreated -Format 'yyyy-MM-dd HH:mm')" } else { "o log $Log só guarda desde $(Get-Date $primeiro[0].TimeCreated -Format 'dd/MM HH:mm')" }) }
    try { return @(Get-WinEvent -LogName $Log -FilterXPath ($Filtro -replace '#DESDE#', "TimeCreated[timediff(@SystemTime) <= $($Days * 86400000)]") -MaxEvents $Maximo -ErrorAction Stop) }
    catch {
        if ("$($_.FullyQualifiedErrorId)" -match '^NoMatchingEventsFound') { return @() }
        throw
    }
}

# Sem auditoria ligada, log vazio não quer dizer que ninguém usa.
function Assert-Auditoria {
    param([string]$Guid, [int]$Bit, [string]$Nome)
    $agora = $script:Contexto.Auditoria[$Guid]
    if ($null -eq $agora -or -not ($agora -band $Bit)) { throw (Select-Texto "a auditoria de $Nome está desligada, então o log não mostra" "auditing of $Nome is off, so the log does not show it") }
}

function Resolve-Conta {
    param([string]$Sid)
    try { return "$(([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]))" } catch { return $Sid }
}

# A que diretório esta máquina pertence. Conta corporativa só adicionada ao Windows não conta como Entra ID.
function Get-Vinculo {
    $entra = @(Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo' -ErrorAction SilentlyContinue)
    return @{ Dominio = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain; Entra = $entra.Count -gt 0 }
}

# Subchaves (ou a própria chave, com -Propria) de cada usuário com sessão aberta.
function Get-ChaveUsuario {
    param([string]$Caminho, [switch]$Propria)
    foreach ($sid in $script:Contexto.Usuarios) {
        $chave = "Registry::HKEY_USERS\$sid\$Caminho"
        if (-not (Test-Path -LiteralPath $chave)) { continue }
        if ($Propria) { Get-ItemProperty -LiteralPath $chave } else { Get-ChildItem -LiteralPath $chave }
    }
}

# Lê as regras de entrada direto do registro: Get-NetFirewallRule leva minutos para cruzar regra e porta.
function ConvertFrom-RegraFirewall {
    param([string]$Texto, [bool]$Local)
    if ($Texto -notmatch '\|Action=Allow\|' -or $Texto -notmatch '\|Active=TRUE\|' -or $Texto -notmatch '\|Dir=In\|') { return }
    $regra = @{ Local = $Local; Protocolo = ''; Programa = ''; Perfis = @(); Portas = @() }
    foreach ($parte in $Texto -split '\|') {
        $nome, $valor = $parte -split '=', 2
        switch -Regex ($nome) {
            '^Protocol$' { $regra.Protocolo = $valor }
            '^Profile$' { $regra.Perfis += $valor }
            '^LPort' { $regra.Portas += $valor }
            '^App$' {
                # Pelo provedor, que ignora maiúsculas: a regra pode dizer %systemroot%
                if ($valor -match '^%([^%]+)%(.*)$') { $resto = $Matches[2]; $valor = "$((Get-Item -LiteralPath "env:$($Matches[1])" -ErrorAction SilentlyContinue).Value)$resto" }
                $regra.Programa = $valor
            }
        }
    }
    return $regra
}

function Read-RegraEntrada {
    $chaves = @{ 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules' = $true; 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules' = $false }
    foreach ($chave in $chaves.Keys) {
        $caminho = ConvertTo-CaminhoRegistro $chave
        if (-not (Test-Path -LiteralPath $caminho)) { continue }
        $dados = Get-ItemProperty -LiteralPath $caminho
        if ($null -eq $dados) { continue }
        foreach ($p in $dados.PSObject.Properties) { if ("$($p.Value)" -like 'v*|*') { ConvertFrom-RegraFirewall $p.Value $chaves[$chave] } }
    }
}

function Test-RegraPorta {
    param($Regra, [int]$Porta, [string]$Programa, [string]$PerfilRede)
    if ($Regra.Protocolo -notin '', '6') { return $false }
    if ($Regra.Perfis -and $Regra.Perfis -notcontains $PerfilRede) { return $false }
    if ($Regra.Programa -and $Regra.Programa -ne $Programa) { return $false }
    if (-not $Regra.Portas) { return $true }
    foreach ($p in $Regra.Portas) {
        if ($p -match '^(\d+)(?:-(\d+))?$') {
            $de = [int]$Matches[1]
            $ate = if ($Matches.ContainsKey(2)) { [int]$Matches[2] } else { $de }
            if ($Porta -ge $de -and $Porta -le $ate) { return $true }
        }
        elseif (($p -eq 'RPC-EPMap' -and $Porta -eq 135) -or ($p -eq 'RPC' -and $Porta -ge 49152)) { return $true }
    }
    return $false
}

function Get-PortaAberta {
    $processos = @{}
    foreach ($p in Get-Process) { $processos["$($p.Id)"] = if ($p.Id -eq 4) { 'System' } else { "$($p.Path)" } }
    $vistas = @{}
    foreach ($c in Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetTCPConnection -Filter 'State=2' | Where-Object { $_.LocalAddress -notmatch '^(127\.|::1$)' }) {
        $programa = "$($processos["$($c.OwningProcess)"])"
        if ($vistas.ContainsKey("$($c.LocalPort)$programa")) { continue }
        $vistas["$($c.LocalPort)$programa"] = $true
        @{ Porta = [int]$c.LocalPort; Programa = $programa; Texto = $(if ($script:Ingles) { "$($c.LocalPort) ($(if ($programa) { ($programa -split '\\')[-1] } else { 'unidentified program' }))" } else { "$($c.LocalPort) ($(if ($programa) { ($programa -split '\\')[-1] } else { 'programa não identificado' }))" }) }
    }
}

# Direto no CIM, e não por Get-SmbSession e afins: esses módulos podem não carregar em Constrained Language Mode.
function Get-Smb {
    param([ValidateSet('Session', 'Connection', 'Share')][string]$Que, [string]$Dialeto = '')
    return @(Get-CimInstance -Namespace root/Microsoft/Windows/SMB -ClassName "MSFT_Smb$Que" | Where-Object { -not $Dialeto -or "$($_.Dialect)" -match $Dialeto })
}

function Get-CompartilhamentoProprio {
    return @(Get-Smb Share | Where-Object { -not $_.Special -and $_.Name -notin 'SYSVOL', 'NETLOGON', 'print$' } | ForEach-Object { $_.Name })
}

# Cada sinal diz onde o controle mexe (Alvos, em regex) e como procurar uso real (Ler, só leitura).
# Ler devolve textos, que valem para todos os alvos, ou @{ Id; Texto; Forte } quando é de um só.
# Forte: alguém usa isso aqui, ou deixou configurado de propósito. Os outros são indício.
$script:Sinais = @(
    @{ Titulo = (Select-Texto 'Cliente entrando por SMB 1' 'Client connecting over SMB 1'); Forte = $true; Alvos = '\\LanmanServer\\Parameters\\(SMB1|RequireSecuritySignature)$', '\\LanmanServer\\MinSmb2Dialect$', '\\NTLMMinServerSec$'
        Ler = {
            Get-Smb Session '^1\.' | ForEach-Object { $(if ($script:Ingles) { "$($_.ClientComputerName) is connected over SMB $($_.Dialect)" } else { "$($_.ClientComputerName) está conectado por SMB $($_.Dialect)" }) }
            $quem = @(Read-Evento 'Microsoft-Windows-SMBServer/Audit' '*[System[(EventID=3000) and #DESDE#]]' | ForEach-Object { $_.Properties[0].Value })
            if ($quem) { $(if ($script:Ingles) { "SMB 1 access in the log: $(Format-Lista $quem)" } else { "acesso por SMB 1 no log: $(Format-Lista $quem)" }) }
            $conf = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            if ((Read-ValorRegistro $conf 'AuditSmb1Access').Valor -ne 1) { $script:Nota = (Select-Texto 'sem auditoria de SMB 1, só vejo quem está conectado agora; ligue com Set-SmbServerConfiguration -AuditSmb1Access $true e analise de novo em alguns dias' 'with SMB 1 auditing off, only whoever is connected now shows up; turn it on with Set-SmbServerConfiguration -AuditSmb1Access $true and analyze again in a few days') }
        }
    }
    @{ Titulo = (Select-Texto 'Cliente entrando por SMB anterior ao 3.1.1' 'Client connecting over SMB older than 3.1.1'); Forte = $true; Alvos = '\\LanmanServer\\MinSmb2Dialect$'
        Ler = { Get-Smb Session '^(2|3\.0)' | ForEach-Object { $(if ($script:Ingles) { "$($_.ClientComputerName) is connected over SMB $($_.Dialect)" } else { "$($_.ClientComputerName) está conectado por SMB $($_.Dialect)" }) } }
    }
    @{ Titulo = (Select-Texto 'Pasta compartilhada nesta máquina' 'Folder shared by this machine'); Forte = $false; Alvos = '\\LanmanServer\\Parameters\\RequireSecuritySignature$', '\\LanmanServer\\MinSmb2Dialect$', '\\NTLMMinServerSec$', '^SeNetworkLogonRight$', '^SeDenyNetworkLogonRight$'
        Ler = { $pastas = Get-CompartilhamentoProprio; if ($pastas) { $(if ($script:Ingles) { "shares $(Format-Lista $pastas); an old device, a local account or a group outside the list may lose access" } else { "compartilha $(Format-Lista $pastas); aparelho antigo, conta local ou grupo fora da lista pode perder o acesso" }) } }
    }
    @{ Titulo = (Select-Texto 'Servidor acessado por SMB 1' 'Server accessed over SMB 1'); Forte = $true; Alvos = '\\mrxsmb10\\Start$', '\\LanmanWorkstation\\Parameters\\RequireSecuritySignature$', '\\LanmanWorkstation\\(MinSmb2Dialect|RequireEncryption)$'
        Ler = { Get-Smb Connection '^1\.' | ForEach-Object { $(if ($script:Ingles) { "uses $($_.ServerName) over SMB $($_.Dialect)" } else { "usa $($_.ServerName) por SMB $($_.Dialect)" }) } }
    }
    @{ Titulo = (Select-Texto 'Servidor acessado por SMB anterior ao 3.1.1' 'Server accessed over SMB older than 3.1.1'); Forte = $true; Alvos = '\\LanmanWorkstation\\MinSmb2Dialect$'
        Ler = { Get-Smb Connection '^(2|3\.0)' | ForEach-Object { $(if ($script:Ingles) { "uses $($_.ServerName) over SMB $($_.Dialect)" } else { "usa $($_.ServerName) por SMB $($_.Dialect)" }) } }
    }
    @{ Titulo = (Select-Texto 'Servidor sem cifra SMB' 'Server without SMB encryption'); Forte = $true; Alvos = '\\LanmanWorkstation\\RequireEncryption$'
        Ler = { Get-Smb Connection '^2\.' | ForEach-Object { $(if ($script:Ingles) { "$($_.ServerName) speaks SMB $($_.Dialect), which does not encrypt" } else { "$($_.ServerName) fala SMB $($_.Dialect), que não cifra" }) } }
    }
    @{ Titulo = (Select-Texto 'Unidade de rede mapeada' 'Mapped network drive'); Forte = $false; Alvos = '\\LanmanWorkstation\\(MinSmb2Dialect|RequireEncryption)$', '\\LanmanWorkstation\\Parameters\\RequireSecuritySignature$'
        Ler = {
            $destinos = @(Get-ChaveUsuario 'Network' | ForEach-Object { (Get-ItemProperty -LiteralPath $_.PSPath).RemotePath })
            if ($destinos) { $(if ($script:Ingles) { "network drive at $(Format-Lista $destinos); check the SMB version of that server" } else { "unidade de rede em $(Format-Lista $destinos); confira a versão do SMB desse servidor" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Pasta de rede sem senha' 'Network folder without a password'); Forte = $true; Alvos = '\\AllowInsecureGuestAuth$'
        Ler = { if ((Read-ValorRegistro 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth').Valor -eq 1) { (Select-Texto 'o acesso a pasta de rede sem senha foi liberado nesta máquina' 'access to network folders without a password was enabled on this machine') } }
    }
    @{ Titulo = (Select-Texto 'Logon com NTLMv1' 'NTLMv1 logon'); Forte = $true; Alvos = '\\LmCompatibilityLevel$', '\\NTLMMinServerSec$'
        Ler = {
            Assert-Auditoria '{0CCE9215-69AE-11D9-BED3-505054503030}' 1 'logon'
            $quem = @(Read-Evento 'Security' "*[System[(EventID=4624) and #DESDE#] and EventData[Data[@Name='LmPackageName']='NTLM V1'] and EventData[Data[@Name='TargetUserSid']!='S-1-5-7']]" | ForEach-Object { $(if ($script:Ingles) { "$($_.Properties[5].Value) from $($_.Properties[11].Value) $($_.Properties[18].Value)" } else { "$($_.Properties[5].Value) de $($_.Properties[11].Value) $($_.Properties[18].Value)" }) })
            if ($quem) { $(if ($script:Ingles) { "NTLMv1 logon: $(Format-Lista $quem)" } else { "logon NTLMv1: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Conta local entrando pela rede' 'Local account connecting over the network'); Forte = $true; Alvos = '^SeDenyNetworkLogonRight$'
        Ler = {
            Assert-Auditoria '{0CCE9215-69AE-11D9-BED3-505054503030}' 1 'logon'
            $quem = @(Read-Evento 'Security' "*[System[(EventID=4624) and #DESDE#] and EventData[Data[@Name='LogonType']='3'] and EventData[Data[@Name='TargetDomainName']='$env:COMPUTERNAME']]" |
                    Where-Object { "$($_.Properties[18].Value)" -notmatch '^(-|127\.|::1$|$)' } | ForEach-Object { $(if ($script:Ingles) { "$($_.Properties[5].Value) from $($_.Properties[18].Value)" } else { "$($_.Properties[5].Value) de $($_.Properties[18].Value)" }) })
            if ($quem) { $(if ($script:Ingles) { "local account used over the network: $(Format-Lista $quem)" } else { "conta local usada pela rede: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Administração remota com conta local' 'Remote administration with a local account'); Forte = $true; Alvos = '\\LocalAccountTokenFilterPolicy$'
        Ler = { if ((Read-ValorRegistro 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy').Valor -eq 1) { (Select-Texto 'a administração remota com conta local foi liberada de propósito nesta máquina' 'remote administration with a local account was enabled on purpose on this machine') } }
    }
    @{ Titulo = (Select-Texto 'Conta com erros repetidos de senha' 'Account with repeated password errors'); Forte = $false; Alvos = '^LockoutBadCount$'
        Ler = {
            Assert-Auditoria '{0CCE9215-69AE-11D9-BED3-505054503030}' 2 (Select-Texto 'falha de logon' 'logon failure')
            $quem = @(Read-Evento 'Security' '*[System[(EventID=4625) and #DESDE#]]' 5000 | Group-Object { $(if ($script:Ingles) { "$($_.Properties[5].Value) on $(Get-Date $_.TimeCreated -Format 'yyyy-MM-dd')" } else { "$($_.Properties[5].Value) em $(Get-Date $_.TimeCreated -Format 'dd/MM')" }) } | Where-Object { $_.Count -ge 5 } | ForEach-Object { $(if ($script:Ingles) { "$($_.Name) ($($_.Count) errors)" } else { "$($_.Name) ($($_.Count) erros)" }) })
            if ($quem) { $(if ($script:Ingles) { "would exceed the limit in a single day: $(Format-Lista $quem)" } else { "passaria do limite num só dia: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Senha local mais velha que o limite' 'Local password older than the limit'); Forte = $true; Alvos = '^MaximumPasswordAge$'
        Ler = {
            param($Alvo)
            $limite = (Get-Date).AddDays(-[int]$Alvo[0].Mudancas[0].novo)
            # PasswordExpires vazio é "nunca expira": a política não alcança essa conta
            $contas = @(Get-LocalUser | Where-Object { $_.Enabled -and $_.PasswordExpires -and $_.PasswordLastSet -lt $limite } | ForEach-Object { $_.Name })
            if ($contas) { $(if ($script:Ingles) { "the password expires as soon as you apply: $(Format-Lista $contas)" } else { "a senha vence assim que aplicar: $(Format-Lista $contas)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Kerberos com RC4' 'Kerberos with RC4'); Forte = $true; Alvos = '\\SupportedEncryptionTypes$'
        Ler = {
            if (-not (Get-Vinculo).Dominio) { $script:Nota = (Select-Texto 'a máquina não está em um domínio' 'the machine is not in a domain'); return }
            if ((Get-SistemaLocal).Papel -ne 'dc') { throw (Select-Texto 'só o log do controlador de domínio mostra quem usa RC4' 'only the domain controller log shows who uses RC4') }
            Assert-Auditoria '{0CCE9240-69AE-11D9-BED3-505054503030}' 1 (Select-Texto 'tíquete de serviço Kerberos' 'Kerberos service ticket')
            $quem = @(Read-Evento 'Security' "*[System[(EventID=4769) and #DESDE#] and EventData[Data[@Name='TicketEncryptionType']='0x17']]" | ForEach-Object { $(if ($script:Ingles) { "$($_.Properties[2].Value) requested by $($_.Properties[0].Value)" } else { "$($_.Properties[2].Value) pedido por $($_.Properties[0].Value)" }) })
            if ($quem) { $(if ($script:Ingles) { "RC4 ticket: $(Format-Lista $quem)" } else { "tíquete RC4: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'LDAP sem assinatura' 'Unsigned LDAP'); Forte = $true; Alvos = '\\LDAPServerIntegrity$'
        Ler = { $n = @(Read-Evento 'Directory Service' '*[System[(EventID=2887 or EventID=2889) and #DESDE#]]'); if ($n) { $(if ($script:Ingles) { "AD logged $($n.Count) unsigned LDAP warning(s) (events 2887 and 2889), the last one on $(Get-Date $n[0].TimeCreated -Format 'yyyy-MM-dd HH:mm')" } else { "o AD registrou $($n.Count) aviso(s) de LDAP sem assinatura (eventos 2887 e 2889), o último em $(Get-Date $n[0].TimeCreated -Format 'dd/MM HH:mm')" }) } }
    }
    @{ Titulo = (Select-Texto 'LDAPS sem vínculo de canal' 'LDAPS without channel binding'); Forte = $true; Alvos = '\\LdapEnforceChannelBinding$'
        Ler = { $n = @(Read-Evento 'Directory Service' '*[System[(EventID=3039 or EventID=3040) and #DESDE#]]'); if ($n) { $(if ($script:Ingles) { "AD logged $($n.Count) warning(s) of LDAPS without channel binding (events 3039 and 3040)" } else { "o AD registrou $($n.Count) aviso(s) de LDAPS sem vínculo de canal (eventos 3039 e 3040)" }) } }
    }
    @{ Titulo = (Select-Texto 'Aparelho com Netlogon vulnerável' 'Device with vulnerable Netlogon'); Forte = $true; Alvos = '\\vulnerablechannelallowlist$'
        Ler = { $n = @(Read-Evento 'System' "*[System[Provider[@Name='NETLOGON'] and (EventID=5830 or EventID=5831) and #DESDE#]]"); if ($n) { $(if ($script:Ingles) { "$($n.Count) vulnerable Netlogon connection(s) accepted by exception (events 5830 and 5831)" } else { "$($n.Count) conexão(ões) Netlogon vulnerável(is) aceita(s) por exceção (eventos 5830 e 5831)" }) } }
    }
    @{ Titulo = (Select-Texto 'Tarefa agendada com senha salva' 'Scheduled task with a saved password'); Forte = $true; Alvos = '\\DisableDomainCreds$'
        Ler = {
            $tarefas = @(Get-CimInstance -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_ScheduledTask |
                    Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and [int]$_.State -ne 1 -and [int]$_.Principal.LogonType -in 1, 6 } | ForEach-Object { $_.TaskName })
            if ($tarefas) { $(if ($script:Ingles) { "task with a saved password: $(Format-Lista $tarefas)" } else { "tarefa com senha salva: $(Format-Lista $tarefas)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Quem perde um direito' 'Who loses a right'); Forte = $true; Alvos = '^Se(?!Deny)'
        Ler = {
            param($Alvo)
            $desativadas = @(Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name; "$($_.SID)" })
            foreach ($a in $Alvo) {
                foreach ($m in $a.Mudancas) {
                    $ficam = @($m.novo -split ',')
                    foreach ($quem in @($m.anterior -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $ficam -notcontains $_ })) {
                        $sid = $quem.TrimStart('*')
                        if ($desativadas -contains $sid) { continue }
                        # Operadores de cópia e afins só importam se houver alguém dentro
                        if ($sid -match '^S-1-5-32-(547|548|549|550|551|555)$') {
                            try { $membros = @(Get-LocalGroupMember -SID $sid -ErrorAction Stop).Count }
                            catch {
                                # O Windows Home, por exemplo, não tem Operadores de cópia: sem grupo, ninguém perde nada.
                                # No controlador de domínio esses grupos sempre existem, e a mesma resposta é só falha de leitura.
                                if ("$($_.FullyQualifiedErrorId)" -like 'GroupNotFound*' -and (Get-SistemaLocal).Papel -ne 'dc') { continue }
                                $membros = (Select-Texto 'não consegui contar os' 'an unknown number of')
                            }
                            if ("$membros" -ne '0') { @{ Id = $a.Controle.id; Forte = $false; Texto = $(if ($script:Ingles) { "$(Resolve-Conta $sid) loses the right ($membros member(s))" } else { "$(Resolve-Conta $sid) perde o direito ($membros membro(s))" }) } }
                        }
                        # Todos, Usuários, Administradores e contas do sistema: é o próprio objetivo do controle
                        elseif ($sid -notmatch '^S-1-(1-0|5-(4|6|9|11|18|19|20|32-\d+))$') { @{ Id = $a.Controle.id; Forte = $true; Texto = $(if ($script:Ingles) { "$(Resolve-Conta $sid) loses this right" } else { "$(Resolve-Conta $sid) perde este direito" }) } }
                    }
                }
            }
        }
    }
    @{ Titulo = (Select-Texto 'Serviço em execução' 'Running service'); Forte = $true; Alvos = '\\Services\\(?!mrxsmb10\\)[^\\]+\\Start$'
        Ler = {
            param($Alvo)
            foreach ($a in $Alvo) {
                foreach ($i in $a.Controle.itens) {
                    $nome = ($i.chave -split '\\')[-1]
                    $s = Get-Service -Name $nome -ErrorAction SilentlyContinue
                    if ($s -and "$($s.Status)" -eq 'Running') { @{ Id = $a.Controle.id; Forte = ($a.Controle.nivel -in 'alto', 'critico'); Texto = $(if ($script:Ingles) { "the $nome service ($($s.DisplayName)) is running" } else { "o serviço $nome ($($s.DisplayName)) está em execução" }) } }
                }
            }
        }
    }
    @{ Titulo = (Select-Texto 'Porta aberta sem regra no firewall' 'Open port without a firewall rule'); Forte = $true; Alvos = '\\WindowsFirewall\\\w+Profile\\(EnableFirewall|DefaultInboundAction)$'
        Ler = {
            param($Alvo)
            $regras = $null
            foreach ($p in 'Domain', 'Private', 'Public') {
                $meus = @($Alvo | Where-Object { "$(Get-Onde $_.Controle.itens[0])" -match "\\${p}Profile\\" })
                if (-not $meus) { continue }
                # A política vence o ajuste local; sem nenhum dos dois, o Windows liga e barra
                $locais = 'HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\' + @{ Domain = 'DomainProfile'; Private = 'StandardProfile'; Public = 'PublicProfile' }[$p]
                $agora = @{ EnableFirewall = 1; DefaultInboundAction = 1 }
                foreach ($chave in $locais, "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\${p}Profile") {
                    foreach ($nome in @($agora.Keys)) { $lido = Read-ValorRegistro $chave $nome; if ($lido.Existe) { $agora[$nome] = $lido.Valor } }
                }
                if ($agora.EnableFirewall -ne 0 -and $agora.DefaultInboundAction -ne 0) { $script:Nota = (Select-Texto 'onde o firewall já está ligado e já barra entrada sem regra, aplicar não muda nada' 'where the firewall is already on and already blocks inbound traffic without a rule, applying changes nothing'); continue }
                if ($null -eq $regras) { $regras = @(Read-RegraEntrada); $portas = @(Get-PortaAberta) }
                $soltas = @($portas | Where-Object { $porta = $_; -not @($regras | Where-Object { Test-RegraPorta $_ $porta.Porta $porta.Programa $p }) } | ForEach-Object { $_.Texto })
                if ($soltas) { foreach ($a in $meus) { @{ Id = $a.Controle.id; Forte = $true; Texto = $(if ($script:Ingles) { "the firewall does not block inbound traffic on the $p network today, and these ports have no rule: $(Format-Lista $soltas 10)" } else { "o firewall hoje não barra entrada na rede $p, e estas portas não têm regra: $(Format-Lista $soltas 10)" }) } } }
            }
        }
    }
    @{ Titulo = (Select-Texto 'Programa que depende de regra local' 'Program that depends on a local rule'); Forte = $false; Alvos = '\\PublicProfile\\AllowLocalPolicyMerge$'
        Ler = {
            $regras = @(Read-RegraEntrada | Where-Object { $_.Local })
            $soltas = @(Get-PortaAberta | Where-Object { $_.Programa -and $_.Programa -ne 'System' -and $_.Programa -notlike "$env:SystemRoot\*" } |
                    Where-Object { $porta = $_; @($regras | Where-Object { Test-RegraPorta $_ $porta.Porta $porta.Programa 'Public' }) } | ForEach-Object { $_.Texto })
            if ($soltas) { $(if ($script:Ingles) { "on a public network, these stop receiving connections: $(Format-Lista $soltas 10)" } else { "em rede pública, deixam de receber conexão: $(Format-Lista $soltas 10)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Área de Trabalho Remota em uso' 'Remote Desktop in use'); Forte = $false; Alvos = '\\Terminal Services\\(fDisableCdm|MaxIdleTime|fPromptForPassword)$'
        Ler = {
            $quem = @(Read-Evento 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' '*[System[(EventID=21 or EventID=25) and #DESDE#]]' | Where-Object { "$($_.Properties[2].Value)" -match '\d' } | ForEach-Object { $_.Properties[0].Value })
            if ($quem) { $(if ($script:Ingles) { "these connect to this machine over RDP: $(Format-Lista $quem)" } else { "entram por RDP nesta máquina: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Conta local entrando por RDP' 'Local account connecting over RDP'); Forte = $true; Alvos = '^SeDenyRemoteInteractiveLogonRight$'
        Ler = {
            $quem = @(Read-Evento 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' '*[System[(EventID=21 or EventID=25) and #DESDE#]]' | Where-Object { "$($_.Properties[2].Value)" -match '\d' -and "$($_.Properties[0].Value)" -like "$env:COMPUTERNAME\*" } | ForEach-Object { $_.Properties[0].Value })
            if ($quem) { $(if ($script:Ingles) { "local account connects over RDP: $(Format-Lista $quem)" } else { "conta local entra por RDP: $(Format-Lista $quem)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'RDP usado a partir desta máquina' 'RDP used from this machine'); Forte = $false; Alvos = '\\AllowEncryptionOracle$', '\\DisablePasswordSaving$'
        Ler = { $destinos = @(Get-ChaveUsuario 'Software\Microsoft\Terminal Server Client\Servers' | ForEach-Object { $_.PSChildName }); if ($destinos) { $(if ($script:Ingles) { "RDP connections made from here: $(Format-Lista $destinos)" } else { "daqui se acessa por RDP: $(Format-Lista $destinos)" }) } }
    }
    @{ Titulo = (Select-Texto 'Assistência Remota usada' 'Remote Assistance used'); Forte = $false; Alvos = '\\Terminal Services\\(fAllowUnsolicited|fAllowToGetHelp)$'
        Ler = { $n = @(Read-Evento 'Microsoft-Windows-RemoteAssistance/Operational' '*[System[#DESDE#]]'); if ($n) { $(if ($script:Ingles) { "Remote Assistance logged $($n.Count) event(s)" } else { "a Assistência Remota registrou $($n.Count) evento(s)" }) } }
    }
    @{ Titulo = (Select-Texto 'Impressora compartilhada por esta máquina' 'Printer shared by this machine'); Forte = $true; Alvos = '\\RegisterSpoolerRemoteRpcEndPoint$', '\\Printers\\RPC\\(RpcProtocols|ForceKerberosForRpc|RpcTcpPort)$', '\\RpcAuthnLevelPrivacyEnabled$', '\\AddPrinterDrivers$'
        Ler = {
            if ("$((Get-Service -Name Spooler).Status)" -ne 'Running') { return }
            $nomes = @(Get-CimInstance -ClassName Win32_Printer -Filter 'Shared=TRUE' | ForEach-Object { $_.Name })
            if ($nomes) { $(if ($script:Ingles) { "shares printers: $(Format-Lista $nomes)" } else { "compartilha impressora: $(Format-Lista $nomes)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Impressora de um servidor de impressão' 'Printer from a print server'); Forte = $false; Alvos = '\\Printers\\RPC\\(RpcUseNamedPipeProtocol|RpcAuthentication)$', '\\RpcAuthnLevelPrivacyEnabled$', '\\PointAndPrint\\', '\\(RedirectionguardPolicy|CopyFilesPolicy)$'
        Ler = { $nomes = @(Get-ChaveUsuario 'Printers\Connections' | ForEach-Object { $_.PSChildName -replace ',', '\' }); if ($nomes) { $(if ($script:Ingles) { "uses server printers: $(Format-Lista $nomes)" } else { "usa impressora de servidor: $(Format-Lista $nomes)" }) } }
    }
    @{ Titulo = (Select-Texto 'Máquina virtual, WSL ou contêiner' 'Virtual machine, WSL or container'); Forte = $false; Alvos = '\\NC_ShowSharedAccessUI$'
        Ler = {
            foreach ($s in 'vmms', 'vmcompute', 'SharedAccess') { if ("$(Get-Service -Name $s -ErrorAction SilentlyContinue | ForEach-Object { $_.Status })" -eq 'Running') { (Select-Texto "o serviço $s está em execução" "the $s service is running") } }
            if (@(Get-ChaveUsuario 'Software\Microsoft\Windows\CurrentVersion\Lxss')) { (Select-Texto 'há distribuição do WSL instalada' 'a WSL distribution is installed') }
        }
    }
    @{ Titulo = (Select-Texto 'Área Restrita do Windows' 'Windows Sandbox'); Forte = $false; Alvos = '\\Sandbox\\AllowNetworking$'
        Ler = { if (Test-Path -LiteralPath "$env:SystemRoot\System32\WindowsSandbox.exe") { (Select-Texto 'a Área Restrita (Sandbox) está instalada' 'Windows Sandbox is installed') } }
    }
    @{ Titulo = (Select-Texto 'Conta pessoal Microsoft' 'Personal Microsoft account'); Forte = $true; Alvos = '\\MicrosoftAccount\\DisableUserAuth$'
        Ler = { $n = @(Get-ChaveUsuario 'Software\Microsoft\OneDrive\Accounts\Personal' -Propria | Where-Object { Get-Campo $_ 'UserEmail' }).Count; if ($n) { (Select-Texto "OneDrive pessoal conectado em $n usuário(s)" "personal OneDrive connected for $n user(s)") } }
    }
    @{ Titulo = (Select-Texto 'Vincular ao Celular' 'Phone Link'); Forte = $false; Alvos = '\\System\\EnableCdp$'
        Ler = { if (Get-Process -Name PhoneExperienceHost -ErrorAction SilentlyContinue) { (Select-Texto 'o Vincular ao Celular está aberto' 'Phone Link is open') } }
    }
    @{ Titulo = (Select-Texto 'Logon automático' 'Automatic logon'); Forte = $true; Alvos = '\\AutoAdminLogon$'
        Ler = { if ("$((Read-ValorRegistro 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon').Valor)" -eq '1') { (Select-Texto 'esta máquina entra sozinha ao ligar' 'this machine signs in by itself when turned on') } }
    }
    @{ Titulo = (Select-Texto 'WinRM sem cifra ou com senha básica' 'WinRM without encryption or with basic password'); Forte = $true; Alvos = '\\WinRM\\Service\\(AllowBasic|AllowUnencryptedTraffic)$'
        Ler = {
            foreach ($nome in 'auth_basic', 'allow_unencrypted') { if ((Read-ValorRegistro 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service' $nome).Valor -eq 1) { (Select-Texto "o WinRM desta máquina foi configurado com $nome" "WinRM on this machine was configured with $nome") } }
        }
    }
    @{ Titulo = (Select-Texto 'Extensão de autenticação de terceiros' 'Third-party authentication extension'); Forte = $false; Alvos = '\\RunAsPPL$', '\\AllowCustomSSPsAPs$'
        Ler = {
            $normais = '', '""', 'scecli', 'rassfm', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'livessp', 'negoexts'
            $extras = @('Notification Packages', 'Security Packages' | ForEach-Object { (Read-ValorRegistro 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' $_).Valor } | Where-Object { $normais -notcontains "$_" })
            if ($extras) { $(if ($script:Ingles) { "loaded in LSASS: $(Format-Lista $extras)" } else { "carregada no LSASS: $(Format-Lista $extras)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Módulo recusado pela proteção do LSASS' 'Module refused by LSASS protection'); Forte = $true; Alvos = '\\RunAsPPL$'
        Ler = {
            $quais = @(Read-Evento 'Microsoft-Windows-CodeIntegrity/Operational' '*[System[(EventID=3065 or EventID=3066) and #DESDE#]]' | ForEach-Object { $_.Properties | ForEach-Object { "$($_.Value)" } | Where-Object { $_ -match '\.dll$' } })
            if ($quais) { $(if ($script:Ingles) { "would stop loading in LSASS: $(Format-Lista $quais)" } else { "deixaria de carregar no LSASS: $(Format-Lista $quais)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'Proxy por descoberta automática' 'Proxy by automatic discovery'); Forte = $true; Alvos = '\\DisableWpad$'
        Ler = { if (@(Resolve-DnsName -Name wpad -Type A -DnsOnly -QuickTimeout -ErrorAction SilentlyContinue)) { (Select-Texto 'o DNS desta rede responde por wpad' 'the DNS of this network answers for wpad') } }
    }
    @{ Titulo = (Select-Texto 'Proxy configurado' 'Configured proxy'); Forte = $false; Alvos = '\\DisableProxyAuthenticationSchemes$'
        Ler = { if (@(Get-ChaveUsuario 'Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Propria | Where-Object { (Get-Campo $_ 'ProxyEnable' 0) -eq 1 -or (Get-Campo $_ 'AutoConfigURL') })) { (Select-Texto 'há proxy configurado; confira se ele pede a senha do Windows' 'a proxy is configured; check whether it asks for the Windows password') } }
    }
    @{ Titulo = (Select-Texto 'Servidor WINS' 'WINS server'); Forte = $true; Alvos = '\\NetBT\\Parameters\\NodeType$', '\\DNSClient\\EnableNetbios$'
        Ler = { $wins = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | ForEach-Object { $_.WINSPrimaryServer }); if (@($wins | Where-Object { $_ })) { $(if ($script:Ingles) { "uses a WINS server: $(Format-Lista $wins)" } else { "usa servidor WINS: $(Format-Lista $wins)" }) } }
    }
    @{ Titulo = (Select-Texto 'Outra ferramenta de atualização' 'Another update tool'); Forte = $false; Alvos = '\\WindowsUpdate\\AU\\', '\\WindowsUpdate\\DeferQualityUpdates'
        Ler = {
            $quais = @(Get-Service -DisplayName 'ManageEngine*', 'SMS Agent Host' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName })
            if ((Read-ValorRegistro 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer').Valor) { $quais += 'WSUS' }
            if ($quais) { $(if ($script:Ingles) { "may already handle patches: $(Format-Lista $quais)" } else { "pode já cuidar dos patches: $(Format-Lista $quais)" }) }
        }
    }
    @{ Titulo = (Select-Texto 'LAPS antigo' 'Legacy LAPS'); Forte = $true; Alvos = '\\Policies\\LAPS\\'
        Ler = { if ((Read-ValorRegistro 'HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled').Valor -eq 1) { (Select-Texto 'o LAPS antigo cuida da senha local; migre antes' 'legacy LAPS manages the local password; migrate first') } }
    }
    @{ Titulo = (Select-Texto 'LAPS sem ter onde guardar a senha' 'LAPS with nowhere to store the password'); Forte = $false; Alvos = '\\Policies\\LAPS\\'
        Fazer = (Select-Texto 'Exclua: sem domínio nem Entra ID, o LAPS não funciona nesta máquina.' 'Exclude it: without a domain or Entra ID, LAPS does not work on this machine.')
        Ler = { $v = Get-Vinculo; if (-not $v.Dominio -and -not $v.Entra) { (Select-Texto 'a máquina não está em um domínio nem no Entra ID, e o LAPS não tem onde guardar a senha' 'the machine is not in a domain or in Entra ID, so LAPS has nowhere to store the password') } }
    }
)

function Test-Alvo {
    param($Controle, [string[]]$Alvos)
    foreach ($item in @($Controle.itens)) { foreach ($alvo in $Alvos) { if ("$(Get-Onde $item)" -match $alvo) { return $true } } }
    return $false
}

# Um parecer por controle pendente. Falha ao olhar nunca vira "nada encontrado".
function Get-Analise {
    param([object[]]$Pendentes)
    $fichas = [ordered]@{}
    foreach ($a in $Pendentes) { $fichas[$a.Controle.id] = @{ Controle = $a.Controle; Fortes = @(); Indicios = @(); Falhas = @(); Limpos = @(); Fazer = '' } }
    foreach ($s in $script:Sinais) {
        $alvos = @($Pendentes | Where-Object { Test-Alvo $_.Controle $s.Alvos })
        if (-not $alvos) { continue }
        $script:Nota = ''
        $falha = ''
        $achados = @()
        try { $achados = @(& $s.Ler $alvos | Where-Object { $_ }) } catch { $falha = "$($_.Exception.Message)".Trim().TrimEnd('.') }
        foreach ($a in $alvos) {
            $ficha = $fichas[$a.Controle.id]
            if ($falha) { $ficha.Falhas += "$($s.Titulo): $falha"; continue }
            $meus = @($achados | Where-Object { $_ -isnot [hashtable] -or $_.Id -eq $a.Controle.id })
            foreach ($x in $meus) {
                $forte = if ($x -is [hashtable]) { $x.Forte } else { $s.Forte }
                $texto = if ($x -is [hashtable]) { $x.Texto } else { "$x" }
                if ($forte) { $ficha.Fortes += $texto } else { $ficha.Indicios += $texto; $ficha.Fazer = "$($s['Fazer'])" }
            }
            if (-not $meus) { $ficha.Limpos += $(if ($script:Ingles) { "$($s.Titulo): nothing found$(if ($script:Nota) { " ($script:Nota)" })" } else { "$($s.Titulo): nada encontrado$(if ($script:Nota) { " ($script:Nota)" })" }) }
        }
    }
    foreach ($id in @($fichas.Keys)) {
        $f = $fichas[$id]
        $f.Parecer = if ($f.Fortes) { 'Uso observado' } elseif ($f.Indicios) { 'Confirmar antes' } elseif ($f.Falhas) { 'Não verificado' }
        elseif ($f.Limpos) { 'Nenhum sinal' } elseif ($f.Controle.motivo) { 'Sem verificação automática' } else { 'Sem risco conhecido' }
        # O conselho próprio do sinal só serve quando é ele que decide o parecer
        if ($f.Parecer -ne 'Confirmar antes') { $f.Fazer = '' }
        $f
    }
}

function Show-Analise {
    param([object[]]$Fichas)
    foreach ($grupo in @{ Nome = 'Uso observado'; Cor = 'Red'; Texto = (Select-Texto 'Uso observado: estes devem quebrar algo' 'Usage found: these are likely to break something') }, @{ Nome = 'Confirmar antes'; Cor = 'Yellow'; Texto = (Select-Texto 'Indício: confirme com quem usa' 'Sign of use: confirm with whoever uses it') }) {
        $meus = @($Fichas | Where-Object { $_.Parecer -eq $grupo.Nome })
        if (-not $meus) { continue }
        Write-Tela ''
        Write-Tela "$($grupo.Texto) ($($meus.Count))" -ForegroundColor $grupo.Cor
        foreach ($f in $meus) {
            Write-Tela "  [$(Get-Nome $f.Controle.nivel)] $($f.Controle.id) $($f.Controle.titulo)" -ForegroundColor $script:Cores[$f.Controle.nivel]
            foreach ($t in @($f.Fortes) + @($f.Indicios)) { Write-Tela (Select-Texto "        Achei: $t" "        Found: $t") }
            if ($f.Fazer) { Write-Tela (Select-Texto "        Faça: $($f.Fazer)" "        Do: $($f.Fazer)") }
            if ($f.Controle.motivo) { Write-Tela $(if ($script:Ingles) { "        Risk: $($f.Controle.motivo)" } else { "        Risco: $($f.Controle.motivo)" }) -ForegroundColor DarkGray }
        }
    }
    $falhas = @($Fichas | ForEach-Object { $_.Falhas } | Select-Object -Unique)
    if ($falhas) {
        Write-Tela ''
        Write-Tela (Select-Texto 'Não consegui verificar:' 'Could not check:') -ForegroundColor Yellow
        foreach ($t in $falhas) {
            Write-Tela "  $t"
            Write-Registro 'ANALYZE' 'aviso' (Select-Texto "Não consegui verificar $t" "Could not check $t") ([ordered]@{ result = 'unreadable' })
        }
    }
    Write-Tela ''
    foreach ($nome in 'Uso observado', 'Confirmar antes', 'Não verificado', 'Nenhum sinal', 'Sem verificação automática', 'Sem risco conhecido') {
        Write-Tela ('  {0,-28} {1,4}' -f (Get-Nome $nome), @($Fichas | Where-Object { $_.Parecer -eq $nome }).Count)
    }
}

# Procura o que pode quebrar e deixa prontas as listas para -Exclude; quem decide é o analista. Devolve as fichas.
function Invoke-Analise {
    param([object[]]$Pendentes)
    Write-Tela ''
    Write-Tela $(if ($script:Ingles) { "What may break: looking for whoever depends on the $($Pendentes.Count) control(s) above. Read-only; logs from the last $Days day(s)." } else { "O que pode quebrar: procurando quem depende dos $($Pendentes.Count) controle(s) acima. Só leitura; logs dos últimos $Days dia(s)." })
    $fichas = @(Get-Analise $Pendentes)
    Show-Analise $fichas
    $usados = @($fichas | Where-Object { $_.Parecer -eq 'Uso observado' } | ForEach-Object { $_.Controle.id })
    $duvidas = @($fichas | Where-Object { $_.Parecer -eq 'Confirmar antes' } | ForEach-Object { $_.Controle.id })
    $script:Saida.excluir = $usados -join ','
    $script:Saida.confirmar = $duvidas -join ','
    foreach ($f in $fichas) { $script:Apontados.Remove($f.Controle.id) }
    foreach ($id in $usados) { $script:Apontados[$id] = 'deve quebrar' }
    foreach ($id in $duvidas) { $script:Apontados[$id] = 'confirme antes' }
    Write-Registro 'ANALYZE' 'info' $(if ($script:Ingles) { "$($fichas.Count) control(s) analyzed: $($usados.Count) likely to break something, $($duvidas.Count) to confirm" } else { "$($fichas.Count) controle(s) analisado(s): $($usados.Count) deve(m) quebrar algo, $($duvidas.Count) a confirmar" }) ([ordered]@{ should_break = $script:Saida.excluir; confirm = $script:Saida.confirmar })
    Write-Tela ''
    if ($script:Interativo) {
        if ($usados) { Write-Tela $(if ($script:Ingles) { "Likely to break: $($usados -join ', ')" } else { "Deve quebrar:  $($usados -join ', ')" }) -ForegroundColor Cyan }
        if ($duvidas) { Write-Tela $(if ($script:Ingles) { "Your call:       $($duvidas -join ', ')" } else { "Você decide:   $($duvidas -join ', ')" }) -ForegroundColor Cyan }
        if ($usados -or $duvidas) { Write-Tela (Select-Texto '  Veja acima o motivo de cada um. No Apply eles aparecem identificados na lista, para você deixar sem marca.' '  The reason for each one is above. In Apply they are flagged in the list, so you can leave them unselected.') }
    }
    elseif ($usados) { Write-Tela $(if ($script:Ingles) { "Likely to break, exclude: -Exclude $($usados -join ',')" } else { "Deve quebrar, exclua:   -Exclude $($usados -join ',')" }) -ForegroundColor Cyan }
    if ($duvidas -and -not $script:Interativo) {
        Write-Tela $(if ($script:Ingles) { "Your call to exclude:     $($duvidas -join ',')" } else { "Você decide se exclui:  $($duvidas -join ',')" }) -ForegroundColor Cyan
        Write-Tela (Select-Texto '  Veja acima o motivo de cada um. Para não aplicar, inclua o número no -Exclude. O que não estiver lá será aplicado.' '  The reason for each one is above. To keep one from being applied, add its number to -Exclude. Whatever is not there will be applied.')
    }
    Write-Tela (Select-Texto 'Nenhum sinal não é garantia: o que só roda no fim do mês pode não aparecer aqui. Faça o piloto antes de expandir.' 'No sign of use is no guarantee: what only runs at month end may not show up here. Run a pilot before rolling out.')
    return $fichas
}

# --- ações ----------------------------------------------------------------------------------

function Show-Resumo {
    param([object[]]$Avaliacao)
    Write-Tela ''
    Write-Tela ('  {0,-9} {1,6} {2,9} {3,9} {4,7}' -f (Select-Texto 'Impacto' 'Impact'), 'Total', (Select-Texto 'Conforme' 'Compliant'), (Select-Texto 'Pendente' 'Pending'), (Select-Texto 'Outros' 'Others'))
    foreach ($n in $script:Niveis) {
        $doNivel = @($Avaliacao | Where-Object { $_.Controle.nivel -eq $n -and -not (Test-Proprio $_.Controle.id) })
        $ok = @($doNivel | Where-Object { $_.Situacao -eq 'Conforme' }).Count
        $pend = @($doNivel | Where-Object { $_.Situacao -eq 'Pendente' }).Count
        Write-Tela ('  {0,-9} {1,6} {2,9} {3,9} {4,7}' -f (Get-Nome $n), $doNivel.Count, $ok, $pend, ($doNivel.Count - $ok - $pend)) -ForegroundColor $script:Cores[$n]
    }
    Write-Tela $(if ($script:Ingles) { "  Baseline compliance: $((Get-Adesao $Avaliacao).Texto)" } else { "  Adesão à baseline: $((Get-Adesao $Avaliacao).Texto)" })
    if (Get-Proprio $Avaliacao) { Write-Tela $(if ($script:Ingles) { "  Own controls: $((Get-Adesao $Avaliacao -Proprios).Texto)" } else { "  Controles próprios: $((Get-Adesao $Avaliacao -Proprios).Texto)" }) }
}

function Get-Proprio {
    param([object[]]$Avaliacao)
    return @($Avaliacao | Where-Object { $_ -and (Test-Proprio $_.Controle.id) })
}

# O separador decimal segue o idioma da mensagem, não o do Windows.
function Format-Pct {
    param($Valor)
    $texto = '{0:N1}%' -f $Valor
    if ($script:Ingles) { return $texto -replace ',', '.' }
    return $texto -replace '\.', ','
}

# Conta como não atendido tudo o que se aplica à máquina e não está conforme, mesmo o que o script não resolve.
# Fica de fora só o que ele não tem como conferir.
function Get-Adesao {
    param([object[]]$Avaliacao, [switch]$Proprios)
    $contam = @($Avaliacao | Where-Object { $_ -and (Test-Proprio $_.Controle.id) -eq [bool]$Proprios -and $_.Situacao -notin 'Não se aplica', 'Conferir à mão' })
    $certos = @($contam | Where-Object { $_.Situacao -eq 'Conforme' }).Count
    if (-not $contam) { return @{ Pct = $null; Texto = (Select-Texto 'nenhum controle se aplica' 'no control applies') } }
    $pct = 100 * $certos / $contam.Count
    return @{ Pct = [decimal]('{0:0}' -f ($pct * 10)) / 10; Texto = (Select-Texto '{0} ({1} de {2} aplicáveis)' '{0} ({1} of {2} applicable)') -f (Format-Pct $pct), $certos, $contam.Count }
}

# "subiu de 61,0% para 83,5% (200 de 240 aplicáveis)"
function Get-Evolucao {
    param($Antes, $Depois)
    if ($null -eq $Antes.Pct -or $null -eq $Depois.Pct) { return $Depois.Texto }
    $de = Format-Pct $Antes.Pct
    if ($Depois.Pct -gt $Antes.Pct) { return (Select-Texto "subiu de $de para $($Depois.Texto)" "rose from $de to $($Depois.Texto)") }
    if ($Depois.Pct -lt $Antes.Pct) { return (Select-Texto "caiu de $de para $($Depois.Texto)" "went down from $de to $($Depois.Texto)") }
    return (Select-Texto "ficou igual, em $($Depois.Texto)" "stayed the same, at $($Depois.Texto)")
}

function Get-Comando {
    param([string]$Opcoes)
    $script = if ($script:Arquivo -match ' ') { """$script:Arquivo""" } else { $script:Arquivo }
    return "powershell.exe -ExecutionPolicy Bypass -File $script $Opcoes"
}

# O que ainda dá para aplicar em cada nível. Com 90% do nível conforme, o resto é sobra (exceções
# de uma rodada anterior) e não segura a subida para o próximo.
function Get-Falta {
    param([object[]]$Avaliacao)
    $fora = @(Split-Lista $Exclude)
    foreach ($n in $script:Niveis) {
        $doNivel = @($Avaliacao | Where-Object { $_.Controle.nivel -eq $n })
        $ids = @($doNivel | Where-Object { $_.Situacao -eq 'Pendente' -and $fora -notcontains $_.Controle.id } | ForEach-Object { $_.Controle.id })
        $ok = @($doNivel | Where-Object { $_.Situacao -eq 'Conforme' }).Count
        if ($ids) { @{ Nivel = $n; Ids = $ids; Quantos = $ids.Count; Sobra = ($ok -ge 9 * $ids.Count) } }
    }
}

function Get-ProximoNivel {
    param([object[]]$Avaliacao)
    return @(Get-Falta $Avaliacao | Where-Object { -not $_.Sobra })[0]
}

function Format-Novo {
    param($Mudanca)
    if ($Mudanca.tipo -eq 'registro' -and $Mudanca.apagar) { return (Select-Texto '(apagar)' '(delete)') }
    return Format-PorTipo $Mudanca.tipo $Mudanca.novo
}

function Format-Mudanca {
    param($Mudanca)
    $onde = if ($Mudanca.tipo -eq 'registro') { "$($Mudanca.chave)\$($Mudanca.nome)" } else { $Mudanca.chave }
    return "${onde}: $(Format-PorTipo $Mudanca.tipo $Mudanca.anterior) -> $(Format-Novo $Mudanca)"
}

function Show-Mudanca {
    param([object[]]$Avaliacao)
    foreach ($n in $script:Niveis) {
        foreach ($a in @($Avaliacao | Where-Object { $_.Controle.nivel -eq $n -and $_.Situacao -eq 'Pendente' })) {
            Write-Tela "  [$(Get-Nome $n)] $($a.Controle.id) $($a.Controle.titulo)" -ForegroundColor $script:Cores[$n]
            if ($a.Controle.motivo) { Write-Tela $(if ($script:Ingles) { "        Caution: $($a.Controle.motivo)" } else { "        Atenção: $($a.Controle.motivo)" }) }
            foreach ($m in $a.Mudancas) { Write-Tela "        $(Format-Mudanca $m)" -ForegroundColor DarkGray }
        }
    }
    $outros = @($Avaliacao | Where-Object { $_.Situacao -in 'Só por GPO', 'Falta parâmetro', 'Erro de leitura' })
    if ($outros) {
        Write-Tela ''
        Write-Tela (Select-Texto '  Não dá para aplicar por aqui:' '  Cannot be applied from here:')
        foreach ($a in $outros) { Write-Tela "    $($a.Controle.id) $($a.Controle.titulo) ($(Get-Nome $a.Situacao))" }
    }
    $maos = @($Avaliacao | Where-Object { $_.Situacao -like '*à mão' })
    if ($maos) {
        Write-Tela ''
        Write-Tela (Select-Texto '  Estes são com você:' '  These are up to you:')
        foreach ($a in $maos) {
            Write-Tela "    $($a.Controle.id) $($a.Controle.titulo) ($(Get-Nome $a.Situacao))"
            Write-Tela "        $($a.Controle.mao)" -ForegroundColor DarkGray
        }
    }
}

# --- relatório do dia ---
# Cada execução deixa uma linha de JSON em historico\<dia>.jsonl, e o Excel do dia é refeito a partir delas: um .xlsx
# não aceita acréscimo. Situação, resultado e ação ficam em código; os textos vêm da tabela de controles.

# O dia no histórico: 2026-12-30, ou 2026-12-30-MS2022 quando quem executa escolhe os controles de outro sistema,
# que não podem se misturar com os desta máquina.
function Get-Dia {
    param([string]$Perfil)
    $dia = Get-Date $script:Comeco -Format 'yyyy-MM-dd'
    if ($Perfil -eq (Get-SistemaLocal).Perfil) { return $dia }
    return "$dia-$($Perfil.ToUpper())"
}

# HOSTNAME-30-12-2026.xlsx
function Get-ArquivoDia {
    param([string]$Dia)
    return Join-Path $BackupPath "$env:COMPUTERNAME-$($Dia -replace '^(\d{4})-(\d\d)-(\d\d)', '$3-$2-$1').xlsx"
}

function Get-PastaHistorico {
    $pasta = Join-Path $BackupPath 'historico'
    # Criada por outra pessoa antes de a pasta ser protegida: não dá para confiar no que ela diz
    if ((Test-Path -LiteralPath $pasta) -and ((Test-Atalho $pasta) -or -not (Test-DonoConfiavel $pasta))) {
        $outro = "historico-recusado-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        Rename-Item -LiteralPath $pasta -NewName $outro
        Write-Tela (Select-Texto "A pasta historico não foi criada por um administrador. Guardei como $outro e comecei outra." "The historico folder was not created by an administrator. It was kept as $outro and a new one was started.") -Erro
    }
    if (-not (Test-Path -LiteralPath $pasta)) {
        $null = New-Item -ItemType Directory -Path $pasta
        $null = Invoke-Nativo 'icacls.exe' @($pasta, '/setowner', '*S-1-5-32-544')
    }
    return $pasta
}

function Read-Execucao {
    param([string]$Dia)
    $arquivo = Join-Path (Get-PastaHistorico) "$Dia.jsonl"
    if (-not (Test-Path -LiteralPath $arquivo)) { return }
    foreach ($linha in @(Get-Content -LiteralPath $arquivo -Encoding UTF8 | Where-Object { $_ })) {
        try { $e = $linha | ConvertFrom-Json } catch { Write-Registro 'REPORT' 'aviso' (Select-Texto "Uma linha de $arquivo está cortada e ficou fora do relatório" "A line of $arquivo is cut short and was left out of the report") @{ result = 'unreadable' }; continue }
        if ($e.maquina -eq $env:COMPUTERNAME) { $e }
    }
}

# A execução como vai para o histórico. Sem $Agora, a máquina não pôde ser lida ou a execução parou no meio.
function ConvertTo-Execucao {
    param([object[]]$Agora = @(), [object[]]$Antes = @(), [hashtable]$Resultados = @{}, [object[]]$Fichas = @(), [string]$Perfil, [switch]$FotoNova, [switch]$Parou)
    $era = @{}; foreach ($a in $Antes) { $era[$a.Controle.id] = $a }
    $sera = @{}; foreach ($a in $Agora) { $sera[$a.Controle.id] = $a }
    $lido = { param($A) if ($A) { @($A.Lidos) -join ' | ' } else { '' } }
    $novo = {
        param($A)
        $c = $A.Controle
        # O que a correção grava. Quem já está certo, ou voltou ao que era, não tem correção de um dos lados
        $mudancas = @(if ($A.Mudancas) { $A.Mudancas } elseif ($era.ContainsKey($c.id)) { $era[$c.id].Mudancas })
        if ($mudancas) { @($mudancas | ForEach-Object { Format-Novo $_ }) -join ' | ' }
        elseif ($A.Situacao -eq 'Conforme') { @($A.Lidos) -join ' | ' }
        else { @($c.itens | Where-Object { Test-Campo $_ 'valor' } | ForEach-Object { if ((Get-Campo $_ 'op') -eq 'existe') { (Select-Texto '(preenchido)' '(filled in)') } else { Format-PorTipo $c.tipo $_.valor } }) -join ' | ' }
    }
    # $estava começa em $null: no 5.1, o vazio de um $(if ...) sem resposta vira {} no JSON
    return [ordered]@{
        maquina = $env:COMPUTERNAME; versao = $script:Versao; perfil = $Perfil; acao = $script:Saida.acao; hora = Get-Date $script:Comeco -Format 'HH:mm'
        escolha = $script:Escolha; fora = @($script:Fora); dias = $Days; foto = "$($script:Saida.backup)"; fotoNova = [bool]$FotoNova; parou = [bool]$Parou
        resumo = @(if ($Agora) { Get-Resumo $Agora $Antes | ForEach-Object { $estava = $null; if ($_.Antes) { $estava = $_.Antes.Pct }; [ordered]@{ impacto = $_.Impacto; antes = $estava; agora = $_.Agora.Pct; texto = $_.Agora.Texto } } })
        controles = @(foreach ($a in $Agora) { [ordered]@{ id = $a.Controle.id; situacao = $a.Situacao; atual = & $lido $a; novo = & $novo $a; erro = $(if ($a.Situacao -eq 'Erro de leitura') { $a.Erro } else { '' }) } })
        mudancas = @(foreach ($n in $script:Niveis) { foreach ($a in $(if ($Agora) { $Agora } else { $Antes })) {
                    $c = $a.Controle
                    if ($c.nivel -ne $n -or -not $Resultados.ContainsKey($c.id)) { continue }
                    [ordered]@{ id = $c.id; resultado = $Resultados[$c.id].Resultado; antes = & $lido $era[$c.id]; agora = & $lido $sera[$c.id]; porque = $Resultados[$c.id].Detalhe }
                } })
        analise = @(foreach ($f in $Fichas) {
                [ordered]@{ id = $f.Controle.id; parecer = $f.Parecer; atual = & $lido $sera[$f.Controle.id]; novo = & $novo $sera[$f.Controle.id]; evidencia = (@($f.Fortes) + @($f.Indicios)) -join ' | '; naoVerificado = @($f.Falhas) -join ' | '; verificado = @($f.Limpos) -join ' | '; fazer = $f.Fazer }
            })
    }
}

# Guarda a execução e atualiza o relatório. Problema aqui não pode fazer uma aplicação certa parecer que falhou.
function Save-Execucao {
    param([object[]]$Agora = @(), [object[]]$Antes = @(), [hashtable]$Resultados = @{}, [object[]]$Fichas = @(), $Catalogo, [switch]$FotoNova, [switch]$Parou, [switch]$SoGuardar)
    $script:NoHistorico = $true
    try {
        $dia = Get-Dia $Catalogo.perfil
        $linha = ConvertTo-Execucao -Agora $Agora -Antes $Antes -Resultados $Resultados -Fichas $Fichas -Perfil $Catalogo.perfil -FotoNova:$FotoNova -Parou:$Parou | ConvertTo-Json -Depth 5 -Compress
        Add-Content -LiteralPath (Join-Path (Get-PastaHistorico) "$dia.jsonl") -Value $linha -Encoding UTF8
        # No Ctrl+C a pessoa quer sair logo: o Excel fica para a execução seguinte
        if ($SoGuardar) { return }
        $arquivo = Save-Dia $dia $Catalogo
        if ($arquivo) { $script:Saida.relatorio = $arquivo; Write-Tela "$(Select-Texto 'Relatório do dia:' 'Report of the day:') $arquivo" }
        Clear-Historico $dia $Catalogo
    }
    catch {
        $causa = Get-CausaErro $_
        $texto = "$(Select-Texto 'O relatório do dia não foi atualizado' 'The report of the day was not updated'): $($causa.Motivo)"
        Write-Registro 'REPORT' 'aviso' $texto ([ordered]@{ result = 'failure'; error = $causa.Codigo; reason = $causa.Motivo; fix = $causa.Solucao; where = $causa.Onde; detail = $causa.Detalhe })
        if ($Silent) { $script:Mensagens += "$($causa.Codigo): $texto $($causa.Solucao)" } else { Write-Tela "$texto $($causa.Detalhe) $($causa.Solucao)" -ForegroundColor Yellow }
    }
}

# Dia que já passou: se o relatório dele ficou para trás, porque estava aberto, atualiza. Depois o histórico sai.
function Clear-Historico {
    param([string]$Hoje, $Catalogo)
    foreach ($a in @(Get-ChildItem -LiteralPath (Get-PastaHistorico) -File | Where-Object { $_.Name -match '^\d{4}-\d\d-\d\d(-\w+)?\.jsonl$' })) {
        # Só os do mesmo sistema: os outros esperam uma execução com o mesmo -Role
        if ($a.BaseName -ge $Hoje -or $a.BaseName.Substring(10) -ne $Hoje.Substring(10)) { continue }
        $relatorio = Get-Item -LiteralPath (Get-ArquivoDia $a.BaseName) -ErrorAction SilentlyContinue
        if ($relatorio -and $relatorio.LastWriteTime -lt $a.LastWriteTime -and -not (Save-Dia $a.BaseName $Catalogo)) { continue }
        Remove-Item -LiteralPath $a.FullName -Force
    }
}

function Format-Quantidade {
    param([int]$Numero, [string]$Um, [string]$Varios)
    return "$Numero $(if ($Numero -eq 1) { $Um } else { $Varios })"
}

# O que aconteceu em uma execução, em uma linha.
function Format-Execucao {
    param($Execucao)
    $e = $Execucao
    $conta = { param([string]$Campo, [string]$Valor, [string]$Lista) @($e.$Lista | Where-Object { $_.$Campo -eq $Valor }).Count }
    $falhas = & $conta 'resultado' 'Falhou' 'mudancas'
    $semFalha = if ($falhas) { Select-Texto "$falhas com falha" "$falhas failed" } else { Select-Texto 'nenhuma falha' 'no failures' }
    if ($e.parou) { return (Select-Texto 'Parou no meio. Rode o Check para ver como ficou; para desfazer, use o Restore.' 'Stopped halfway. Run Check to see how it was left; to undo it, use Restore.') }
    switch ($e.acao) {
        'check' { if ($e.fotoNova) { Select-Texto "Foto e backup $($e.foto)" "Snapshot and backup $($e.foto)" } else { Select-Texto "Nada mudou desde o backup $($e.foto)" "Nothing changed since backup $($e.foto)" } }
        'analyze' {
            $partes = @(Format-Quantidade @($e.analise).Count (Select-Texto 'mudaria' 'would change') (Select-Texto 'mudariam' 'would change'))
            $partes += Format-Quantidade (& $conta 'parecer' 'Uso observado' 'analise') (Select-Texto 'deve quebrar algo' 'likely to break something') (Select-Texto 'devem quebrar algo' 'likely to break something')
            $partes += "$(& $conta 'parecer' 'Confirmar antes' 'analise') $(Select-Texto 'a confirmar' 'to confirm')"
            $partes -join ', '
        }
        'apply' {
            if (-not $e.mudancas) { Select-Texto 'Nada a aplicar na seleção' 'Nothing to apply in the selection' }
            else {
                $partes = @((Format-Quantidade (& $conta 'resultado' 'Aplicado' 'mudancas') (Select-Texto 'aplicado' 'applied') (Select-Texto 'aplicados' 'applied')), $semFalha)
                if ($e.fora) { $partes += "$(@($e.fora).Count) $(Select-Texto 'de fora' 'left out')" }
                "$($partes -join ', ')$(if ($e.fotoNova) { Select-Texto '. Sem Check antes, a foto foi tirada na hora' '. With no Check before, the snapshot was taken on the spot' })"
            }
        }
        'restore' {
            $partes = @()
            $partes += Format-Quantidade (& $conta 'resultado' 'Restaurado' 'mudancas') (Select-Texto 'voltou ao que era' 'went back to what it was') (Select-Texto 'voltaram ao que eram' 'went back to what they were')
            $partes += $semFalha
            $partes -join ', '
        }
    }
}

# Refaz o Excel de um dia inteiro. Devolve o arquivo gravado, ou vazio se não deu.
function Save-Dia {
    param([string]$Dia, $Catalogo)
    $execucoes = @(Read-Execucao $Dia)
    $lidas = @($execucoes | Where-Object { $_.controles })
    if (-not $lidas) { return '' }
    $primeira = $lidas[0]; $ultima = $lidas[-1]
    $controle = @{}; foreach ($c in $Catalogo.controles) { $controle[$c.id] = $c }
    $data = if ($Dia -match '^(\d{4})-(\d\d)-(\d\d)') { Select-Texto "$($Matches[3])/$($Matches[2])/$($Matches[1])" $Matches[0] }

    $base = [ordered]@{
        Aba = ''; Data = $Dia.Substring(0, 10); Hora = ''; Maquina = $env:COMPUTERNAME; Baseline = $Catalogo.nome; Acao = ''; Numero = ''; Secao = ''; Controle = ''; Impacto = ''; Resultado = ''; Parecer = ''
        Onde = ''; ValorAnterior = ''; ValorAtual = ''; ValorRecomendado = ''; PorQue = ''; Evidencia = ''; Verificado = ''; NaoVerificado = ''; Recomendacao = ''; RiscoConhecido = ''; Justificativa = ''; Backup = ''
    }
    $nova = {
        param([string]$Aba, $C, $Campos)
        $linha = [ordered]@{}
        foreach ($campo in $base.Keys) { $linha[$campo] = if ($Campos.ContainsKey($campo)) { $Campos[$campo] } else { $base[$campo] } }
        $linha.Aba = $Aba
        if ($C) {
            $linha.Numero = $C.id; $linha.Secao = $C.secao; $linha.Controle = $C.titulo; $linha.Impacto = $C.nivel; $linha.RiscoConhecido = $C.motivo; $linha.Justificativa = $C.justificativa
            $linha.Onde = @($C.itens | ForEach-Object { Get-Onde $_ }) -join ' | '
        }
        New-Object PSObject -Property $linha
    }

    # O que mudou, na ordem em que mudou, e quem ficou de fora por escolha
    $mudou = @{}; $excluido = @{}; $analisado = @{}
    $mudancas = @(foreach ($e in $execucoes) {
            foreach ($id in @($e.fora)) {
                $excluido[$id] = $e.hora
                # Vale a última decisão: quem deixou de fora depois não quer mais saber da falha ou da volta de antes
                if ($mudou.ContainsKey($id) -and $mudou[$id].Resultado -ne 'Aplicado') { $mudou.Remove($id) }
            }
            foreach ($f in @($e.analise)) { $analisado[$f.id] = @{ Ficha = $f; Hora = $e.hora } }
            foreach ($m in @($e.mudancas)) {
                $mudou[$m.id] = @{ Resultado = $m.resultado; Hora = $e.hora; PorQue = $m.porque }
                if ($controle.ContainsKey($m.id)) { & $nova 'Mudanças' $controle[$m.id] @{ Hora = $e.hora; Acao = $script:NomesAcao[$e.acao]; Resultado = $m.resultado; ValorAnterior = $m.antes; ValorAtual = $m.agora; PorQue = $m.porque; Backup = $e.foto } }
            }
        })

    # Como a máquina está na última leitura do dia
    $itens = @(foreach ($s in $ultima.controles) {
            if (-not $controle.ContainsKey($s.id)) { continue }
            $c = $controle[$s.id]
            $antes = if ($mudou.ContainsKey($s.id)) { $mudou[$s.id] } else { @{ Resultado = ''; Hora = ''; PorQue = '' } }
            $resultado = if ($s.situacao -in 'Não se aplica', 'Corrigir à mão', 'Conferir à mão') { $s.situacao } else { 'Não aplicado' }
            $porque = switch ($s.situacao) {
                'Conforme' {
                    if ($antes.Resultado -eq 'Aplicado') { $resultado = 'Aplicado'; "$(Select-Texto "Aplicado às $($antes.Hora)." "Applied at $($antes.Hora).") $($antes.PorQue)" }
                    else { $resultado = 'Já conforme'; Select-Texto "O controle $($c.id) já era atendido." "Control $($c.id) was already met." }
                }
                'Pendente' {
                    if ($antes.Resultado -in 'Falhou', 'Restaurado') { $resultado = $antes.Resultado; "$($antes.Hora): $($antes.PorQue)" }
                    elseif ($antes.Resultado -eq 'Aplicado') { Select-Texto "Foi aplicado às $($antes.Hora), mas não ficou. Outra ferramenta pode mandar neste item: rode gpresult /h gpo.html e procure a GPO; se não houver, veja o antivírus." "It was applied at $($antes.Hora), but it did not stay. Another tool may control this item: run gpresult /h gpo.html and look for the GPO; if there is none, check the antivirus." }
                    elseif ($excluido.ContainsKey($c.id)) { Select-Texto "Excluído por quem executou às $($excluido[$c.id]), com -Exclude ou sem marcar no modo interativo." "Excluded by whoever ran it at $($excluido[$c.id]), with -Exclude or by not selecting it in interactive mode." }
                    else { Select-Texto "Pendente: não atende ao valor recomendado (nível $($c.nivel))." "Pending: it does not meet the recommended value ($(Get-Nome $c.nivel) level)." }
                }
                'Falta parâmetro' { Select-Texto 'Depende de um texto do ambiente: -AdministratorName, -GuestName, -LegalNoticeTitle ou -LegalNoticeText.' 'Depends on a text of your environment: -AdministratorName, -GuestName, -LegalNoticeTitle or -LegalNoticeText.' }
                'Só por GPO' { Select-Texto 'Política do domínio: só vale em uma GPO na raiz do domínio, como a Default Domain Policy. O modelo de GPO (-ExportGpo) traz o valor.' 'Domain policy: it only works in a GPO at the domain root, such as the Default Domain Policy. The GPO guide (-ExportGpo) has the value.' }
                'Corrigir à mão' { Select-Texto "O ArmorW confere, mas não corrige sozinho. Como resolver: $($c.mao)" "ArmorW checks it but does not fix it by itself. How to fix: $($c.mao)" }
                'Conferir à mão' { Select-Texto "O ArmorW não sabe conferir este. $($c.mao)" "ArmorW cannot check this one. $($c.mao)" }
                'Não se aplica' { Select-Texto 'O recurso não existe nesta máquina, ou nenhum usuário está com sessão aberta.' 'The feature does not exist on this machine, or no user is signed in.' }
                default { Select-Texto "Não consegui ler: $($s.erro)" "Could not read it: $($s.erro)" }
            }
            & $nova 'Controles' $c @{ Hora = $ultima.hora; Resultado = $resultado; ValorAtual = $s.atual; ValorRecomendado = $s.novo; PorQue = $porque; Backup = $ultima.foto }
        })
    $como = @{}; foreach ($i in $itens) { $como[$i.Numero] = $i.Resultado }
    $analise = @(foreach ($p in $script:Pareceres) { foreach ($c in $Catalogo.controles) {
                if (-not $analisado.ContainsKey($c.id) -or $analisado[$c.id].Ficha.parecer -ne $p) { continue }
                $f = $analisado[$c.id].Ficha
                # Linha gravada pela 0.14.0 no mesmo dia não tem este campo
                $fazer = Get-Campo $f 'fazer' ''
                & $nova 'Análise' $c @{ Hora = $analisado[$c.id].Hora; Parecer = $p; Resultado = "$($como[$c.id])"; ValorAnterior = $f.atual; ValorRecomendado = $f.novo; Evidencia = $f.evidencia; Verificado = $f.verificado; NaoVerificado = $f.naoVerificado; Recomendacao = $(if ($fazer) { $fazer } else { $script:Dicas[$p] }) }
            } })

    # A adesão de cada nível no começo e no fim do dia
    $resumo = @(foreach ($r in $ultima.resumo) {
            $um = $primeira.resumo | Where-Object { $_.impacto -eq $r.impacto } | Select-Object -First 1
            $estava = if (-not $um) { $r.agora } elseif ($null -ne $um.antes) { $um.antes } else { $um.agora }
            @{ Impacto = $r.impacto; Antes = @{ Pct = $estava }; Agora = @{ Pct = $r.agora; Texto = $r.texto } }
        })
    $geral = $resumo[0]
    $evoluiu = $mudancas.Count -gt 0 -or $geral.Antes.Pct -ne $geral.Agora.Pct
    $linhaTempo = @(foreach ($e in $execucoes) {
            $r = $e.resumo | Select-Object -First 1
            $adesao = if (-not $r -or $null -eq $r.agora) { '-' } elseif ($null -ne $r.antes) { "$(Format-Pct $r.antes) → $(Format-Pct $r.agora)" } else { Format-Pct $r.agora }
            & $nova 'Execuções' $null @{ Hora = $e.hora; Acao = "$($script:NomesAcao[$e.acao]) $($e.escolha)".Trim(); PorQue = Format-Execucao $e; Resultado = $adesao; Backup = $(if ($e.acao -eq 'apply' -and $e.foto) { $e.foto } else { '-' }) }
        })
    # Conta controles, e não aplicações: quem foi aplicado duas vezes no dia entra uma vez, e vale como ficou
    $ficou = @{}; foreach ($m in $mudancas) { $ficou[$m.Numero] = $m.Resultado }
    $soma = { param([string]$Qual, [string]$Um, [string]$Varios) $q = @($ficou.Values | Where-Object { $_ -eq $Qual }).Count; if ($q) { Format-Quantidade $q $Um $Varios } }
    $partes = @(
        & $soma 'Aplicado' (Select-Texto 'aplicado' 'applied') (Select-Texto 'aplicados' 'applied')
        & $soma 'Falhou' (Select-Texto 'com falha' 'failed') (Select-Texto 'com falha' 'failed')
        & $soma 'Restaurado' (Select-Texto 'restaurado' 'restored') (Select-Texto 'restaurados' 'restored')
    )
    # O primeiro diz do que se fala: "6 controles aplicados, 3 restaurados"
    if ($partes) { $partes[0] = $partes[0] -replace '^1 ', "1 $(Select-Texto 'controle' 'control') " -replace '^(\d+) (?!control)', "`$1 $(Select-Texto 'controles' 'controls') " }
    $frase = if ($evoluiu) { Select-Texto "Em ${data}: $(if ($partes) { "$($partes -join ', '). " })A adesão à baseline $(Get-Evolucao $geral.Antes $geral.Agora)." "On ${data}: $(if ($partes) { "$($partes -join ', '). " })Baseline compliance $(Get-Evolucao $geral.Antes $geral.Agora)." }
    else { Select-Texto "Foto da máquina em ${data}: a adesão à baseline é de $($geral.Agora.Texto)." "Snapshot of the machine on ${data}: baseline compliance is $($geral.Agora.Texto)." }

    $ordenar = { param($Lista) foreach ($n in $script:Niveis) { $Lista | Where-Object { $_.Impacto -eq $n } } }
    $faltam = @(& $ordenar @($itens | Where-Object { $_.Resultado -in 'Não aplicado', 'Falhou', 'Corrigir à mão', 'Restaurado' }))
    $pendentes = @($ultima.controles | Where-Object { $_.situacao -eq 'Pendente' -and $controle.ContainsKey($_.id) })
    $falta = @(foreach ($n in $script:Niveis) {
            $q = @($pendentes | Where-Object { $controle[$_.id].nivel -eq $n }).Count
            if ($q) { @{ Nivel = $n; Quantos = $q; Comando = Get-Comando "-Action Apply -Level $($script:NiveisIngles[$n])" } }
        })
    $olhados = @($execucoes | Where-Object { $_.acao -eq 'analyze' } | Select-Object -Last 1)
    $sistema = Get-SistemaLocal
    $sobre = @(
        "$(Select-Texto 'Máquina' 'Machine')|$env:COMPUTERNAME, $($sistema.Nome)"
        if ($sistema.Home) { "$(Select-Texto 'Edição' 'Edition')|$(Get-AvisoHome)" }
        (Select-Texto 'Baseline|Hardening customizado, com base no CIS' 'Baseline|Customized hardening, based on CIS')
        if ($olhados) { Select-Texto "Logs do Analyze|últimos $($olhados[0].dias) dia(s)" "Analyze logs|last $($olhados[0].dias) day(s)" }
        (Select-Texto "Versão|ArmorW $script:Versao, em homologação: uso em produção ainda não validado" "Version|ArmorW $script:Versao, under testing: not validated for production use yet")
    )
    $linhas = @($resumo | ForEach-Object {
            $proprio = $_.Impacto -eq 'proprios'
            & $nova 'Resumo' $null @{ Numero = 'RESUMO'; Controle = $(if ($proprio) { Select-Texto 'Controles próprios' 'Own controls' } else { Select-Texto 'Adesão à baseline' 'Baseline compliance' }); Impacto = $(if ($proprio) { 'todos' } else { $_.Impacto }); Resultado = $(if ($evoluiu) { Get-Evolucao $_.Antes $_.Agora } else { $_.Agora.Texto }) }
        }) + $linhaTempo + $mudancas + $analise + $itens
    return Save-Relatorio $linhas (Get-ArquivoDia $Dia) {
        $daBase = @($itens | Where-Object { -not (Test-Proprio $_.Numero) })
        $proprios = @($itens | Where-Object { Test-Proprio $_.Numero })
        @{ Nome = (Select-Texto 'Resumo' 'Summary'); Xml = Format-ResumoDia $daBase $linhaTempo $resumo $evoluiu $falta $analise $sobre $frase $data }
        if ($mudancas) { @{ Nome = (Select-Texto 'Mudanças' 'Changes'); Xml = Format-FolhaTabela $mudancas $script:ColunasMudancas '6CB33F' } }
        if ($analise) { @{ Nome = (Select-Texto 'Análise' 'Analysis'); Xml = Format-FolhaTabela $analise $script:ColunasAnalise 'FA9917' } }
        @{ Nome = (Select-Texto 'Pendentes' 'Pending'); Xml = Format-FolhaTabela $faltam $script:ColunasPendentes 'FA9917' (Select-Texto 'Nada pendente.' 'Nothing pending.') }
        @{ Nome = (Select-Texto 'Controles' 'Controls'); Xml = Format-FolhaTabela $daBase $script:ColunasControles '0078AC' }
        if ($proprios) { @{ Nome = (Select-Texto 'Próprios' 'Own controls'); Xml = Format-FolhaTabela $proprios $script:ColunasControles '003B5C' } }
    }
}

# A adesão geral, por nível e a dos controles próprios. Antes só existe quando algo mudou.
function Get-Resumo {
    param([object[]]$Agora, [object[]]$Antes = @())
    foreach ($n in @('todos') + $script:Niveis) {
        $filtro = { param($Lista) @($Lista | Where-Object { $n -eq 'todos' -or $_.Controle.nivel -eq $n }) }
        @{ Controle = (Select-Texto 'Adesão à baseline' 'Baseline compliance'); Impacto = $n; Agora = Get-Adesao (& $filtro $Agora); Antes = $(if ($Antes) { Get-Adesao (& $filtro $Antes) }) }
    }
    if (Get-Proprio $Agora) { @{ Controle = (Select-Texto 'Controles próprios' 'Own controls'); Impacto = 'proprios'; Agora = Get-Adesao $Agora -Proprios; Antes = $(if ($Antes) { Get-Adesao $Antes -Proprios }) } }
}

function Show-Proximo {
    param([object[]]$Avaliacao)
    $falta = @(Get-Falta $Avaliacao)
    if (-not $falta) { Write-Tela (Select-Texto 'Nada mais a aplicar por aqui.' 'Nothing else to apply here.') -ForegroundColor Green; return }
    foreach ($f in @($falta | Where-Object { $_.Sobra })) {
        Write-Tela ''
        Write-Tela $(if ($script:Ingles) { "Left out in the $(Get-Nome $f.Nivel) level, $($f.Quantos): $($f.Ids -join ', ')" } else { "Ficou de fora no nível $($f.Nivel), $($f.Quantos): $($f.Ids -join ', ')" }) -ForegroundColor $script:Cores[$f.Nivel]
        $ingles = $script:NiveisIngles[$f.Nivel]
        Write-Tela $(if ($script:Ingles) { "  To apply only what is missing: $(if ($script:Interativo) { "go back to the start, Apply, $ingles level" } else { Get-Comando "-Action Apply -Level $ingles" })" } else { "  Para aplicar só o que falta: $(if ($script:Interativo) { "volte ao início, Apply, nível $ingles" } else { Get-Comando "-Action Apply -Level $ingles" })" })
    }
    $proximo = Get-ProximoNivel $Avaliacao
    if (-not $proximo) { return }
    $script:Saida.proximo_nivel = $script:NiveisIngles[$proximo.Nivel].ToLower()
    Write-Tela ''
    Write-Tela $(if ($script:Ingles) { "Next level: $(Get-Nome $proximo.Nivel), $($proximo.Quantos) pending. Before moving up, use the machine for a few days without complaints and run Analyze." } else { "Próximo nível: $($proximo.Nivel), $($proximo.Quantos) pendente(s). Antes de subir, use a máquina alguns dias sem reclamação e rode o Analyze." }) -ForegroundColor Cyan
}

function Show-AvisoFull {
    param([object[]]$Pendentes)
    $porNivel = @($script:Niveis | ForEach-Object { $n = $_; "$(@($Pendentes | Where-Object { $_.Controle.nivel -eq $n }).Count) $(Get-Nome $n)" }) -join ', '
    Write-Tela ''
    Write-Tela (Select-Texto 'ATENÇÃO: MODO FULL' 'CAUTION: FULL MODE') -ForegroundColor Red
    Write-Tela $(if ($script:Ingles) { "Applies the whole catalog at once: $($Pendentes.Count) control(s) ($porNivel)." } else { "Aplica de uma vez todo o catálogo: $($Pendentes.Count) controle(s) ($porNivel)." })
    Write-Tela (Select-Texto 'O impacto pode ser muito grande: parar serviços, cortar a rede, impedir logon e acesso remoto.' 'The impact can be very large: stopped services, network cut off, logon and remote access blocked.')
    $riscos = @($Pendentes | Where-Object { $_.Controle.nivel -eq 'critico' -and $_.Controle.motivo } | ForEach-Object { $_.Controle.motivo } | Select-Object -Unique)
    foreach ($r in $riscos) { Write-Tela "  - $r" }
    Write-Tela (Select-Texto 'Itens com trava UEFI não voltam com a restauração do ArmorW.' 'Items with a UEFI lock do not come back when ArmorW restores a backup.')
    Write-Tela (Select-Texto 'Só siga com janela combinada, backup completo ou snapshot e outro meio de entrar na máquina.' 'Go ahead only with an agreed maintenance window, a full backup or snapshot, and another way into the machine.')
    Write-Tela (Select-Texto 'O caminho recomendado é um nível por vez: Baixo, Medio, Alto e Critico.' 'The recommended path is one level at a time: Low, Medium, High and Critical.') -ForegroundColor Yellow
}

function Invoke-Aplicacao {
    param([object[]]$Avaliacao, [object[]]$Tudo, [string]$PerfilEscolhido, $Catalogo)
    $pendentes = @($Avaliacao | Where-Object { $_.Situacao -eq 'Pendente' })
    $foto = Get-FotoAtual $PerfilEscolhido
    $tirada = -not $foto
    if ($tirada) {
        $foto = Save-Foto $Tudo $PerfilEscolhido -Automatica
        Write-Tela (Select-Texto "Não havia um Check antes: tirei a foto da máquina e salvei o backup em $($foto.Pasta)" "There was no Check before: the snapshot was taken and the backup was saved to $($foto.Pasta)") -ForegroundColor Yellow
    }

    $itens = @()
    foreach ($a in $pendentes) {
        foreach ($m in $a.Mudancas) {
            $i = [ordered]@{ controle = $a.Controle.id; tipo = $m.tipo; chave = $m.chave; anterior = $m.anterior }
            if ($m.tipo -eq 'registro') { $i.nome = $m.nome; $i.existia = $m.existia; $i.tipoAnterior = $m.tipoAnterior }
            $itens += $i
        }
    }
    $pasta = $foto.Pasta
    $id = Get-NovoCarimbo $pasta 'apply-{0}.json'
    $estado = [ordered]@{
        armor = $script:Versao; id = $id; maquina = $env:COMPUTERNAME; perfil = $PerfilEscolhido
        niveis = @($pendentes | ForEach-Object { $_.Controle.nivel } | Select-Object -Unique); itens = @($itens)
    }
    # A anotação vai para o disco antes da primeira mudança: se cair no meio, dá para voltar
    $arquivo = Join-Path $pasta "apply-$id.json"
    Save-Backup $arquivo $estado
    Protect-Backup $arquivo
    Write-Registro 'BACKUP' 'info' (Select-Texto "Valores anteriores anotados em $arquivo" "Previous values written to $arquivo") ([ordered]@{ result = 'success'; backup = $foto.Nome; items = $itens.Count })
    $script:Saida.mudou = $true; $script:Saida.reiniciar = $true; $script:Saida.backup = $foto.Nome

    $arquivoChaves = Join-Path $pasta "apply-$id-chaves.txt"
    $secedit = @(); $erros = @{}
    foreach ($a in $pendentes) {
        $c = $a.Controle
        # Uma linha antes e outra depois: se a máquina cair no meio, o registro mostra em qual controle foi
        Write-Registro 'CONTROL' 'info' $(if ($script:Ingles) { "Applying $($c.id) $($c.titulo). $(@($a.Mudancas | ForEach-Object { Format-Mudanca $_ }) -join '; ')" } else { "Aplicando $($c.id) $($c.titulo). $(@($a.Mudancas | ForEach-Object { Format-Mudanca $_ }) -join '; ')" }) ([ordered]@{ control = $c.id; level = $script:NiveisIngles[$c.nivel]; result = 'started' })
        try {
            foreach ($m in $a.Mudancas) {
                if ($m.tipo -eq 'registro') {
                    if ($m.apagar) { Clear-ValorRegistro $m.chave $m.nome; continue }
                    $criadas = @(Initialize-Chave $m.chave)
                    if ($criadas) { Add-Content -LiteralPath $arquivoChaves -Value $criadas -Encoding UTF8 }
                    Write-ValorRegistro $m.chave $m.nome $m.novoTipo $m.novo
                }
                elseif ($m.tipo -eq 'auditoria') { Write-Auditoria $m.chave $m.novo }
                elseif ($m.tipo -eq 'log') { Write-TamanhoCanal $m.chave $m.novo }
                else { $secedit += $m }
            }
        }
        catch { $erros[$a.Controle.id] = Get-CausaErro $_ }
    }
    $codigoPolitica = Write-PoliticaSeguranca $secedit $pasta "apply-$id"

    # Só conta como aplicado o que, relido do sistema, está conforme
    $depois = @(Get-Avaliacao @($pendentes | ForEach-Object { $_.Controle }) (Get-PastaTrabalho))
    $falhas = 0; $resultados = @{}
    foreach ($d in $depois) {
        if ($d.Situacao -eq 'Conforme') {
            Write-Registro 'CONTROL' 'info' $(if ($script:Ingles) { "Applied $($d.Controle.id) $($d.Controle.titulo)" } else { "Aplicado $($d.Controle.id) $($d.Controle.titulo)" }) ([ordered]@{ control = $d.Controle.id; level = $script:NiveisIngles[$d.Controle.nivel]; result = 'success' })
            $resultados[$d.Controle.id] = @{ Resultado = 'Aplicado'; Detalhe = (Select-Texto 'Não atendia, e o valor foi ajustado para o recomendado.' 'It was not met, and the value was set to the recommended one.') }
            continue
        }
        $falhas++
        $causa = if ($erros.ContainsKey($d.Controle.id)) { $erros[$d.Controle.id] }
        elseif ($codigoPolitica -and $d.Controle.tipo -in 'sistema', 'direito') {
            @{
                Codigo = 'SECEDIT_FAILED'; Motivo = (Select-Texto "O secedit não gravou a política local (código $codigoPolitica)." "secedit did not write the local policy (code $codigoPolitica)."); Onde = 'Write-PoliticaSeguranca'; Detalhe = ''
                Solucao = $(if ($script:Ingles) { "Open $(Join-Path $pasta "apply-$id.log"): it shows which line was refused." } else { "Abra $(Join-Path $pasta "apply-$id.log"): ele mostra qual linha foi recusada." })
            }
        }
        else {
            @{
                Codigo = 'NOT_PERSISTED'; Motivo = (Select-Texto 'O valor foi gravado, mas não ficou.' 'The value was written, but it did not stay.'); Onde = 'Invoke-Aplicacao'; Detalhe = @($d.Mudancas | ForEach-Object { Format-Mudanca $_ }) -join '; '
                Solucao = (Select-Texto 'Outra ferramenta manda neste item. Rode gpresult /h gpo.html e procure a GPO; se não houver, veja o antivírus.' 'Another tool controls this item. Run gpresult /h gpo.html and look for the GPO; if there is none, check the antivirus.')
            }
        }
        Write-Erro $causa 'CONTROL' "$($d.Controle.id) $($d.Controle.titulo)" ([ordered]@{ control = $d.Controle.id; level = $script:NiveisIngles[$d.Controle.nivel] })
        $resultados[$d.Controle.id] = @{ Resultado = 'Falhou'; Detalhe = "$($causa.Motivo) $($causa.Solucao)" }
    }
    $novas = @{}
    foreach ($d in $depois) { $novas[$d.Controle.id] = $d }
    $final = @($Tudo | ForEach-Object { if ($novas.ContainsKey($_.Controle.id)) { $novas[$_.Controle.id] } else { $_ } })
    Write-Tela ''
    Write-Tela $(if ($script:Ingles) { "$($depois.Count - $falhas) control(s) applied, $falhas failed." } else { "$($depois.Count - $falhas) controles aplicados, $falhas com falha." }) -ForegroundColor $(if ($falhas) { 'Yellow' } else { 'Green' })
    Write-Tela "$(Select-Texto 'Adesão à baseline:' 'Baseline compliance:') $(Get-Evolucao (Get-Adesao $Tudo) (Get-Adesao $final))." -ForegroundColor Cyan
    if (Get-Proprio $final) { Write-Tela "$(Select-Texto 'Controles próprios:' 'Own controls:') $(Get-Evolucao (Get-Adesao $Tudo -Proprios) (Get-Adesao $final -Proprios))." -ForegroundColor Cyan }
    Save-Execucao -Agora $final -Antes $Tudo -Resultados $resultados -Catalogo $Catalogo -FotoNova:$tirada
    Write-Tela ''
    Write-Tela (Select-Texto 'Reinicie a máquina: serviços, SMB, LSASS e firewall só leem parte disso na partida.' 'Restart the machine: services, SMB, LSASS and the firewall only read part of this at startup.')
    Write-Tela (Select-Texto 'Depois de reiniciar, rode o Check: ele confere o que ficou e salva o backup deste ponto. Sem ele, o Restore desfaz o próximo nível junto com este.' 'After restarting, run Check: it verifies what stayed and saves the backup of this point. Without it, Restore undoes the next level together with this one.') -ForegroundColor Yellow
    Show-Proximo $final
    Write-Tela "$(Select-Texto 'Para desfazer' 'To undo'): $(Get-Comando "-Action Restore -Backup $($foto.Nome)")"
    $script:Saida.aplicados = $depois.Count - $falhas; $script:Saida.falhas = $falhas
    $script:Saida.adesao_antes = (Get-Adesao $Tudo).Pct; $script:Saida.adesao = (Get-Adesao $final).Pct; $script:Saida.adesao_proprios = (Get-Adesao $final -Proprios).Pct
    return ($falhas -eq 0)
}

# O arquivo de estado é dado, não ordem: só vale o que também está no catálogo.
function Test-ItemConhecido {
    param($Item, $Catalogo)
    $chave = $Item.chave -replace '^HKU\\S-1-[\d-]+\\', 'HKU\*\'
    foreach ($c in $Catalogo.controles) {
        if ($c.id -ne $Item.controle) { continue }
        foreach ($i in $c.itens) {
            if ($c.tipo -ne $Item.tipo) { continue }
            if ($c.tipo -eq 'registro' -and $i.chave -eq $chave -and $i.nome -eq $Item.nome) { return $true }
            if ($c.tipo -eq 'sistema' -and $i.chave -eq $chave) { return $true }
            if ($c.tipo -eq 'direito' -and $i.privilegio -eq $chave) { return $true }
            if ($c.tipo -eq 'auditoria' -and $i.guid -eq $chave) { return $true }
            if ($c.tipo -eq 'log' -and $i.log -eq $chave) { return $true }
        }
    }
    return $false
}

# Confere uma aplicação antes de desfazer. Roda para todas antes da primeira: descobrir um problema na segunda
# deixaria a máquina no meio do caminho.
function Assert-Backup {
    param($Registro)
    if (-not $Registro.Estado) { Exit-ComErro 'BACKUP_UNREADABLE' $(if ($script:Ingles) { "Could not read $($Registro.Arquivo). Nothing was restored." } else { "Não consegui ler $($Registro.Arquivo). Nada foi restaurado." }) `
            (Select-Texto 'O arquivo foi cortado, por disco cheio ou queda de energia. Os valores de antes estão em valores.json, na mesma pasta.' 'The file was cut short, by a full disk or a power loss. The previous values are in valores.json, in the same folder.') }
    if (-not (Test-DonoConfiavel $Registro.Pasta) -or -not (Test-DonoConfiavel $Registro.Arquivo)) { Exit-ComErro 'BACKUP_OWNER' $(if ($script:Ingles) { "Backup $($Registro.Foto) is not owned by an administrator. It will not be restored." } else { "O backup $($Registro.Foto) não pertence a um administrador. Não vou restaurar." }) `
            (Select-Texto 'Alguém sem permissão pode ter mexido nele. Descubra quem é o dono da pasta antes de confiar no conteúdo.' 'Someone without permission may have changed it. Find out who owns the folder before trusting its content.') }
    if ($Registro.Estado.maquina -ne $env:COMPUTERNAME) { Exit-ComErro 'BACKUP_OTHER_MACHINE' $(if ($script:Ingles) { "Backup $($Registro.Foto) belongs to another machine ($($Registro.Estado.maquina))." } else { "O backup $($Registro.Foto) é de outra máquina ($($Registro.Estado.maquina))." }) `
            (Select-Texto 'Restaure na máquina de origem. Os valores de uma não servem para a outra.' 'Restore it on the machine it came from. The values of one do not fit the other.') }
}

# O arquivo de registro de uma conta desta máquina. Vazio quando a conta ou a pasta dela foi apagada.
function Get-PerfilFechado {
    param([string]$Sid)
    $chave = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid"
    if (-not (Test-Path -LiteralPath $chave)) { return '' }
    $arquivo = Join-Path (Get-ItemProperty -LiteralPath $chave).ProfileImagePath 'NTUSER.DAT'
    if (Test-Path -LiteralPath $arquivo) { return $arquivo }
    return ''
}

# O dado no formato do arquivo .reg. Texto vai em hexadecimal: aspas, barra e acento chegam como eram.
function ConvertTo-DadoReg {
    param([string]$Tipo, $Valor)
    if ($Tipo -eq 'REG_DWORD') { return 'dword:{0:x8}' -f [int]$Valor }
    if ($Tipo -eq 'REG_BINARY') { return 'hex:' + (@($Valor | ForEach-Object { '{0:x2}' -f [int]$_ }) -join ',') }
    if ($Tipo -eq 'REG_QWORD') {
        $hexa = '{0:x16}' -f [long]$Valor
        return 'hex(b):' + (@(foreach ($i in 14, 12, 10, 8, 6, 4, 2, 0) { $hexa.Substring($i, 2) }) -join ',')
    }
    # Cada texto termina em zero, e a lista toda termina em mais um
    $texto = if ($Tipo -eq 'REG_MULTI_SZ') { (@($Valor | Where-Object { $_ } | ForEach-Object { "$_`0" }) -join '') + "`0" } else { "$Valor`0" }
    $bytes = foreach ($letra in $texto.ToCharArray()) { $n = [int]$letra; '{0:x2}' -f ($n % 256); '{0:x2}' -f [int](($n - $n % 256) / 256) }
    return "hex($(@{ REG_SZ = 1; REG_EXPAND_SZ = 2; REG_MULTI_SZ = 7 }[$Tipo])):$($bytes -join ',')"
}

# Devolve os valores de quem não está com sessão aberta: abre o arquivo de registro da pessoa, grava e fecha.
# Só o reg.exe mexe nele, porque o PowerShell deixaria a chave aberta e o arquivo ficaria preso. O nome é outro, e não
# o da conta, para a pessoa não encontrar o lugar dela ocupado se entrar bem nessa hora.
function Restore-PerfilFechado {
    param([string]$Sid, [string]$Arquivo, [object[]]$Itens, [string[]]$Criadas)
    $aberto = "ArmorW-$Sid"
    # Já aberto é sobra de uma vez em que não deu para fechar: serve
    $r = Invoke-Nativo 'reg.exe' @('query', "HKEY_USERS\$aberto")
    if ($r.Codigo -ne 0) { $r = Invoke-Nativo 'reg.exe' @('load', "HKU\$aberto", $Arquivo) }
    if ($r.Codigo -ne 0) {
        Exit-ComErro 'USER_PROFILE' $(if ($script:Ingles) { "The owner of these settings is not signed in, and their profile could not be opened (reg.exe, code $($r.Codigo))." } else { "O dono destas configurações não está com sessão aberta, e não consegui abrir o perfil dele (reg.exe, código $($r.Codigo))." }) `
        (Select-Texto 'Outro programa pode estar com o perfil aberto: espere alguns minutos e restaure de novo. Se continuar, peça que a pessoa entre no Windows e tente outra vez.' 'Another program may have the profile open: wait a few minutes and restore again. If it still fails, ask the person to sign in to Windows and try once more.')
    }
    try {
        $linhas = @('Windows Registry Editor Version 5.00') + @(foreach ($i in $Itens) {
                ''
                "[$($i.chave -replace '^HKU\\S-1-[\d-]+', "HKEY_USERS\$aberto")]"
                "`"$($i.nome -replace '\\', '\\' -replace '"', '\"')`"=$(if ($i.existia) { ConvertTo-DadoReg $i.tipoAnterior $i.anterior } else { '-' })"
            })
        $importar = Join-Path (Get-PastaTrabalho) 'perfil.reg'
        Set-Content -LiteralPath $importar -Value $linhas -Encoding Unicode
        $r = Invoke-Nativo 'reg.exe' @('import', $importar)
        if ($r.Codigo -ne 0) { Exit-ComErro 'USER_PROFILE_WRITE' $(if ($script:Ingles) { "Could not write to the profile of an account that is not signed in (reg.exe, code $($r.Codigo))." } else { "Não consegui gravar no perfil de uma conta sem sessão aberta (reg.exe, código $($r.Codigo))." }) `
            (Select-Texto 'Outro programa pode estar com o perfil aberto: espere alguns minutos e restaure de novo. Se continuar, peça que a pessoa entre no Windows e tente outra vez.' 'Another program may have the profile open: wait a few minutes and restore again. If it still fails, ask the person to sign in to Windows and try once more.') }
        # Apaga só as chaves que o ArmorW criou e que voltaram a ficar vazias
        foreach ($chave in @($Criadas | Sort-Object -Property Length -Descending)) {
            $chave = $chave -replace '^HKU\\S-1-[\d-]+', "HKEY_USERS\$aberto"
            $dentro = Invoke-Nativo 'reg.exe' @('query', $chave)
            if ($dentro.Codigo -eq 0 -and -not @($dentro.Saida | Where-Object { $_.Trim() -and $_.Trim() -ne $chave })) { $null = Invoke-Nativo 'reg.exe' @('delete', $chave, '/f') }
        }
    }
    finally {
        # O antivírus pode estar lendo o arquivo: insiste um pouco
        foreach ($espera in 200, 400, 800, 1600, 0) {
            $r = Invoke-Nativo 'reg.exe' @('unload', "HKU\$aberto")
            if ($r.Codigo -eq 0) { break }
            Start-Sleep -Milliseconds $espera
        }
        if ($r.Codigo -ne 0) { Exit-ComErro 'USER_PROFILE_STUCK' $(if ($script:Ingles) { "The profile of an account that is not signed in could not be closed (reg.exe, code $($r.Codigo))." } else { "Não consegui fechar o perfil de uma conta sem sessão aberta (reg.exe, código $($r.Codigo))." }) `
            (Select-Texto 'Reinicie a máquina antes que essa pessoa entre no Windows. Sem isso, ela pode receber um perfil temporário.' 'Restart the machine before that person signs in to Windows. Otherwise they may get a temporary profile.') }
    }
}

function Restore-Backup {
    param($Registro)
    $estado = $Registro.Estado
    $catalogo = Read-Catalogo $estado.perfil
    Write-Registro 'RESTORE' 'marco' "$(Select-Texto 'Desfazendo' 'Undoing') $(Format-Aplicacao $Registro)" ([ordered]@{ backup = $Registro.Foto; run = $Registro.Nome; result = 'started' })
    $script:Saida.mudou = $true; $script:Saida.reiniciar = $true; $script:Saida.backup = $Registro.Foto
    $falhas = 0; $secedit = @(); $comErro = @{}; $resultados = @{}; $semSessao = [ordered]@{}
    foreach ($i in @($estado.itens)) {
        $rotulo = "$($i.chave)$(if ($i.tipo -eq 'registro') { '\' + $i.nome })"
        try {
            if (-not (Test-ItemConhecido $i $catalogo)) { Exit-ComErro 'BACKUP_UNKNOWN_ITEM' (Select-Texto 'O item não está no catálogo e foi ignorado.' 'The item is not in the catalog and was ignored.') `
            (Select-Texto 'O arquivo de backup foi alterado ou é de outra versão do ArmorW. Confira o item à mão.' 'The backup file was changed or comes from another ArmorW version. Check the item manually.') }
            if ($i.tipo -eq 'registro') {
                if ($i.chave -match '^HKU\\(S-1-[\d-]+)\\' -and -not (Test-Path -LiteralPath "Registry::HKEY_USERS\$($Matches[1])")) {
                    $semSessao[$Matches[1]] = @($semSessao[$Matches[1]] | Where-Object { $_ }) + $i  # uma conta por vez, logo abaixo
                    continue
                }
                $script:CacheChave = @{}
                if ($i.existia) {
                    $null = Initialize-Chave $i.chave
                    Write-ValorRegistro $i.chave $i.nome $i.tipoAnterior $i.anterior
                }
                elseif ((Read-ValorRegistro $i.chave $i.nome).Existe) { Clear-ValorRegistro $i.chave $i.nome }
            }
            elseif ($i.tipo -eq 'auditoria') { Write-Auditoria $i.chave $i.anterior }
            elseif ($i.tipo -eq 'log') { Write-TamanhoCanal $i.chave $i.anterior }
            else { $secedit += @{ tipo = $i.tipo; chave = $i.chave; novo = $i.anterior; controle = $i.controle } }
        }
        catch {
            $falhas++
            $comErro[$i.controle] = Get-CausaErro $_
            Write-Erro $comErro[$i.controle] 'CONTROL' "$($i.controle) $rotulo" ([ordered]@{ control = $i.controle; backup = $Registro.Foto })
        }
    }
    $arquivoChaves = $Registro.Chaves
    $criadas = @(if (Test-Path -LiteralPath $arquivoChaves) { Get-Content -LiteralPath $arquivoChaves -Encoding UTF8 })
    foreach ($sid in @($semSessao.Keys)) {
        $dela = $semSessao[$sid]
        try {
            $arquivo = Get-PerfilFechado $sid
            if (-not $arquivo) { continue }  # perfil apagado: não há o que devolver
            Restore-PerfilFechado $sid $arquivo $dela @($criadas | Where-Object { $_ -like "HKU\$sid\*" })
            Write-Registro 'USER_PROFILE' 'info' (Select-Texto "Conta sem sessão aberta: $($dela.Count) item(ns) devolvido(s) no perfil dela" "Account not signed in: $($dela.Count) item(s) restored in its profile") ([ordered]@{ account = $sid; items = $dela.Count; result = 'success' })
        }
        catch {
            $falhas += $dela.Count
            $causa = Get-CausaErro $_
            $ids = @($dela | ForEach-Object { $_.controle } | Select-Object -Unique)
            foreach ($id in $ids) { $comErro[$id] = $causa }
            Write-Erro $causa 'USER_PROFILE' "$sid, $($ids -join ', ')" ([ordered]@{ account = $sid; control = $ids -join ','; backup = $Registro.Foto })
        }
    }
    $null = Write-PoliticaSeguranca $secedit $Registro.Pasta $Registro.Rotulo
    if ($secedit) {
        $agora = Read-PoliticaSeguranca (Join-Path (Get-PastaTrabalho) 'politica-local.inf')
        foreach ($m in $secedit) {
            $tabela = if ($m.tipo -eq 'sistema') { $agora.Sistema } else { $agora.Direitos }
            $lido = if ($tabela.ContainsKey($m.chave)) { $tabela[$m.chave] } else { '' }
            if ((@($lido -split ',' | Sort-Object) -join ',') -ne (@("$($m.novo)" -split ',' | Sort-Object) -join ',')) {
                $falhas++
                $comErro[$m.controle] = @{
                    Codigo = 'NOT_PERSISTED'; Motivo = (Select-Texto 'O valor antigo foi gravado, mas não ficou.' 'The old value was written, but it did not stay.'); Onde = 'Restore-Backup'; Detalhe = (Select-Texto "$($m.chave): esperado '$($m.novo)', ficou '$lido'" "$($m.chave): expected '$($m.novo)', found '$lido'")
                    Solucao = (Select-Texto 'Outra ferramenta manda neste item. Rode gpresult /h gpo.html e procure a GPO.' 'Another tool controls this item. Run gpresult /h gpo.html and look for the GPO.')
                }
                Write-Erro $comErro[$m.controle] 'CONTROL' $m.controle ([ordered]@{ control = $m.controle; backup = $Registro.Foto })
            }
        }
    }

    # Apaga só as chaves que o ArmorW criou e que voltaram a ficar vazias
    foreach ($chave in @($criadas | Sort-Object -Property Length -Descending)) {
        $caminho = ConvertTo-CaminhoRegistro $chave
        if (-not (Test-Path -LiteralPath $caminho)) { continue }
        $item = Get-Item -LiteralPath $caminho
        if ($item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) { Remove-Item -LiteralPath $caminho }
    }
    $script:CacheChave = @{}
    if ($falhas -eq 0) { Set-Content -LiteralPath $Registro.Marca -Value (Get-Date -Format 's') -Encoding UTF8 }
    foreach ($id in @($estado.itens | ForEach-Object { $_.controle } | Select-Object -Unique)) {
        # A falha já foi registrada, com o motivo
        if ($comErro.ContainsKey($id)) { $resultados[$id] = @{ Resultado = 'Falhou'; Detalhe = "$($comErro[$id].Motivo) $($comErro[$id].Solucao)" }; continue }
        $resultados[$id] = @{ Resultado = 'Restaurado'; Detalhe = (Select-Texto "Voltou ao valor de antes do Apply de $(Format-Carimbo $Registro.Nome)." "Back to the value from before the Apply of $(Format-Carimbo $Registro.Nome).") }
        Write-Registro 'CONTROL' 'info' (Select-Texto "Voltou ao que era: $id" "Back to what it was: $id") ([ordered]@{ control = $id; backup = $Registro.Foto; result = 'success' })
    }
    Write-Registro 'RESTORE' $(if ($falhas) { 'erro' } else { 'marco' }) "$(Format-Aplicacao $Registro): $falhas $(Select-Texto 'item(ns) não voltaram' 'item(s) not restored')" ([ordered]@{ backup = $Registro.Foto; run = $Registro.Nome; result = $(if ($falhas) { 'failure' } else { 'success' }) })
    return @{ Falhas = $falhas; Resultados = $resultados }
}

# A máquina antes ou depois da restauração, para o relatório. Não conseguir ler não pode impedir a volta.
function Get-Leitura {
    param($Catalogo)
    try { return @(Get-Avaliacao $Catalogo.controles (Get-PastaTrabalho)) }
    catch {
        $causa = Get-CausaErro $_
        Write-Registro 'REPORT' 'aviso' "$(Select-Texto 'Restauração sem relatório' 'Restore without a report'): $($causa.Motivo)" ([ordered]@{ result = 'failure'; error = $causa.Codigo; reason = $causa.Motivo; fix = $causa.Solucao; where = $causa.Onde; detail = $causa.Detalhe })
        Write-Tela "$(Select-Texto 'Não consegui ler a máquina para o relatório. A restauração segue sem ele' 'Could not read the machine for the report. The restore goes on without it'): $($causa.Motivo)" -ForegroundColor Yellow
    }
}

function Invoke-Restauracao {
    param([string]$Escolhido, $Catalogo)
    $todas = @(Get-ListaFoto)
    $lista = @($todas | Where-Object { $_.Aplicacoes })
    if (-not $lista) { Write-Tela (Select-Texto 'Nenhuma aplicação do ArmorW está valendo nesta máquina: não há o que desfazer.' 'No ArmorW change is in effect on this machine: there is nothing to undo.'); return $true }
    # O Check feito depois do último Apply guarda a máquina já alterada: voltar para ele não desfaria nada
    if ($Escolhido -eq 'latest') { $Escolhido = $lista[0].Nome }
    if (-not $Escolhido -and $Yes) { Exit-ComErro 'BACKUP_NOT_CHOSEN' (Select-Texto 'Falta dizer para qual Check voltar.' 'The Check to go back to was not given.') (Select-Texto 'Acrescente -Backup latest, para o Check anterior ao último Apply, ou -Backup com o nome da pasta.' 'Add -Backup latest, for the Check before the last Apply, or -Backup with the folder name.') }
    if (-not $Escolhido) {
        Write-Tela ''
        for ($i = 0; $i -lt $lista.Count; $i++) {
            Write-Tela "  [$($i + 1)] $(Format-Foto $lista[$i]). $(Select-Texto 'Desfaz' 'Undoes'): $(@($lista[$i].Aplicacoes | ForEach-Object { Format-Aplicacao $_ }) -join '; ')"
        }
        if ($lista.Count -gt 1) { Write-Tela (Select-Texto '  Voltar para um mais antigo desfaz também o que está acima dele.' '  Going back to an older one also undoes what is listed above it.') }
        $r = Read-Host (Select-Texto 'Voltar para qual? (número, Enter cancela)' 'Go back to which one? (number, Enter cancels)')
        if ($r -notmatch '^\d+$' -or [int]$r -lt 1 -or [int]$r -gt $lista.Count) { Write-Tela (Select-Texto 'Cancelado.' 'Cancelled.'); $script:Cancelado = $true; return $true }
        $Escolhido = $lista[[int]$r - 1].Nome
    }
    $destino = $todas | Where-Object { $_.Nome -eq $Escolhido -and -not $_.Superada } | Select-Object -First 1
    if (-not $destino) { Exit-ComErro 'BACKUP_NOT_FOUND' (Select-Texto "O backup $Escolhido não existe ou já foi restaurado." "Backup $Escolhido does not exist or was already restored.") $(if ($script:Ingles) { "Available: $(@($lista | ForEach-Object { $_.Nome }) -join ', ')." } else { "Disponíveis: $(@($lista | ForEach-Object { $_.Nome }) -join ', ')." }) }
    # Para voltar a uma foto, tudo o que veio depois dela sai antes, da mudança mais nova para a mais antiga
    $fila = @($lista | Where-Object { $_.Nome -ge $Escolhido } | ForEach-Object { $_.Aplicacoes })
    if (-not $fila) { Write-Tela "$(Format-Foto $destino): $(Select-Texto 'nada foi aplicado depois dele, então não há o que desfazer.' 'nothing was applied after it, so there is nothing to undo.')"; return $true }
    Write-Tela "$(Select-Texto 'Volto para' 'Going back to'): $(Format-Foto $destino)."
    Write-Tela "$(Select-Texto 'O que será desfeito' 'What will be undone'): $(@($fila | ForEach-Object { Format-Aplicacao $_ }) -join '; ')."
    foreach ($b in $fila) { Assert-Backup $b }
    if (-not $Yes -and (Read-Host (Select-Texto 'Para restaurar, digite RESTORE' 'To restore, type RESTORE')) -cne 'RESTORE') { Write-Tela (Select-Texto 'Cancelado.' 'Cancelled.'); $script:Cancelado = $true; return $true }
    $antes = @(Get-Leitura $Catalogo)
    $resultados = @{}; $falhas = 0
    foreach ($b in $fila) {
        $volta = Restore-Backup $b
        foreach ($id in $volta.Resultados.Keys) { $resultados[$id] = $volta.Resultados[$id] }
        $falhas = $volta.Falhas
        if ($falhas) { Write-Tela $(if ($script:Ingles) { "$(Format-Aplicacao $b): $falhas item(s) not restored. Stopped here." } else { "$(Format-Aplicacao $b): $falhas item(ns) não voltaram. Parei aqui." }) -Erro; break }
        Write-Tela "$(Select-Texto 'Desfeito' 'Undone'): $(Format-Aplicacao $b)." -ForegroundColor Green
    }
    $script:Saida.backup = $destino.Nome
    # As fotos mais novas mostram uma máquina que não existe mais: o próximo Apply não pode anotar nelas
    if (-not $falhas) { foreach ($f in $todas) { if ($f.Dados -and $f.Nome -gt $Escolhido) { Set-Content -LiteralPath (Join-Path $f.Pasta 'superada.txt') -Value (Get-Date -Format 's') -Encoding UTF8 } } }
    $depois = @(if ($antes) { Get-Leitura $Catalogo })
    if ($depois) {
        $script:Saida.adesao_antes = (Get-Adesao $antes).Pct; $script:Saida.adesao = (Get-Adesao $depois).Pct; $script:Saida.adesao_proprios = (Get-Adesao $depois -Proprios).Pct
        Write-Tela "$(Select-Texto 'Adesão à baseline:' 'Baseline compliance:') $(Get-Evolucao (Get-Adesao $antes) (Get-Adesao $depois))." -ForegroundColor Cyan
    }
    Save-Execucao -Agora $depois -Antes $antes -Resultados $resultados -Catalogo $Catalogo
    if ($falhas) { return $false }
    Write-Tela (Select-Texto 'Reinicie a máquina para tudo valer. Controles com trava UEFI não voltam pelo registro.' 'Restart the machine for everything to take effect. Controls with a UEFI lock do not come back through the registry.')
    return $true
}

function Select-Controle {
    param($Catalogo, [string[]]$SoNiveis, [string[]]$SoIds, [string[]]$Fora)
    $todos = @($Catalogo.controles)
    foreach ($id in @($SoIds) + @($Fora)) {
        if ($id -and -not @($todos | Where-Object { $_.id -eq $id })) { Exit-ComErro 'UNKNOWN_CONTROL' $(if ($script:Ingles) { "Control $id does not exist for $($Catalogo.nome)." } else { "O controle $id não existe para $($Catalogo.nome)." }) `
            (Select-Texto 'Confira o número na planilha do Check. Um comando gerado em outra versão do Windows pode trazer números que não existem aqui.' 'Check the number in the Check spreadsheet. A command generated on another Windows version may carry numbers that do not exist here.') }
    }
    return @($todos | Where-Object {
            (-not $SoNiveis -or $SoNiveis -contains $_.nivel) -and (-not $SoIds -or $SoIds -contains $_.id) -and ($Fora -notcontains $_.id)
        })
}

# Pergunta até a resposta servir. Na terceira que não serve, desiste e devolve vazio: sem teclado, o menu
# ficaria girando para sempre.
function Read-Opcao {
    param([string]$Texto, [string]$Aceita)
    foreach ($tentativa in 1..3) {
        $r = "$(Read-Host $Texto)".Trim()
        if ($r -match $Aceita) { return $r }
        Write-Tela (Select-Texto '  Não entendi. Digite o número de uma das opções acima.' '  Not understood. Type the number of one of the options above.') -ForegroundColor Yellow
    }
    return ''
}

function Read-Acao {
    $aplicadas = @(Get-ListaFoto | ForEach-Object { $_.Aplicacoes })
    $volta = if (-not $aplicadas) { Select-Texto 'nada para desfazer por enquanto' 'nothing to undo yet' }
    else { Select-Texto "desfazer o que foi aplicado. O último foi $(Format-Aplicacao $aplicadas[0])" "undo what was applied. The last one was $(Format-Aplicacao $aplicadas[0])" }
    Write-Tela ''
    Write-Tela (Select-Texto 'O que você quer fazer?' 'What do you want to do?') -ForegroundColor Cyan
    Write-Tela (Select-Texto '  [1] Check      verificar: mede a adesão e salva o backup. Comece por aqui' '  [1] Check      measure compliance and save the backup. Start here')
    Write-Tela (Select-Texto '  [2] Analyze    analisar: o que mudaria e o que pode quebrar, sem mudar nada' '  [2] Analyze    what would change and what may break, without changing anything')
    Write-Tela (Select-Texto '  [3] Apply      aplicar: todos os controles de um nível ou só os que você marcar' '  [3] Apply      every control of a level or only the ones you select')
    Write-Tela "  [4] Restore    $(Select-Texto 'restaurar: ' '')$volta"
    Write-Tela (Select-Texto '  [0] Sair' '  [0] Exit')
    return @{ '1' = 'Check'; '2' = 'Analyze'; '3' = 'Apply'; '4' = 'Restore' }["$(Read-Opcao (Select-Texto 'Opção' 'Option') '^[0-4]$')"]
}

function Read-Nivel {
    param([object[]]$Avaliacao)
    Write-Tela ''
    Write-Tela (Select-Texto 'Qual nível?' 'Which level?') -ForegroundColor Cyan
    for ($i = 0; $i -lt $script:Niveis.Count; $i++) {
        $n = $script:Niveis[$i]
        $quantos = @($Avaliacao | Where-Object { $_.Controle.nivel -eq $n -and $_.Situacao -eq 'Pendente' }).Count
        Write-Tela ((Select-Texto '  [{0}] {1,-9} {2,-8} {3} pendente(s)' '  [{0}] {1,-9} {3} pending') -f ($i + 1), $script:NiveisIngles[$n], $n, $quantos) -ForegroundColor $script:Cores[$n]
    }
    Write-Tela (Select-Texto '  [5] Todos' '  [5] All')
    Write-Tela (Select-Texto '  [0] Voltar ao início' '  [0] Back to the start')
    $r = @(Split-Lista (Read-Opcao (Select-Texto 'Opção (mais de um: 1,2)' 'Option (more than one: 1,2)') '^([1-5]([,; ]+[1-5])*|0)$'))
    if ($r -contains '5') { return $script:Niveis }
    return @($r | Where-Object { $_ -match '^[1-4]$' } | Select-Object -Unique | ForEach-Object { $script:Niveis[[int]$_ - 1] })
}

# Transforma "3,5-9 18.4.2" nos números dos controles. Um que não exista invalida a resposta inteira.
function ConvertTo-Marca {
    param([string]$Resposta, [string[]]$Ids)
    $alvos = @(); $estranhos = @()
    foreach ($x in Split-Lista $Resposta) {
        if ($Ids -contains $x) { $alvos += $x; continue }
        if ($x -notmatch '^(\d{1,3})(?:-(\d{1,3}))?$') { $estranhos += $x; continue }
        $de = [int]$Matches[1]; $ate = if ($Matches[2]) { [int]$Matches[2] } else { $de }
        if ($de -lt 1 -or $ate -gt $Ids.Count -or $de -gt $ate) { $estranhos += $x; continue }
        $alvos += $Ids[($de - 1)..($ate - 1)]
    }
    return @{ Alvos = @($alvos | Select-Object -Unique); Estranhos = $estranhos }
}

# Devolve os números dos controles a aplicar; vazio quando a pessoa volta ao início.
# Lista digitada: a que funciona em Constrained Language Mode, onde o PowerShell não deixa ler tecla por tecla
function Read-ListaDigitada {
    param([object[]]$Pendentes)
    $ids = @($Pendentes | ForEach-Object { $_.Controle.id })
    $marcas = @{}
    $mostra = {
        param([string[]]$Quais)
        for ($i = 0; $i -lt $ids.Count; $i++) {
            if ($Quais -notcontains $ids[$i]) { continue }
            $c = $Pendentes[$i].Controle
            $nota = if ($script:Apontados.ContainsKey($c.id)) { "  <- $(Select-Texto 'análise' 'analysis'): $(Get-Nome $script:Apontados[$c.id])" } else { '' }
            Write-Tela ('  [{0}] {1,3}  {2,-12} {3}{4}' -f $(if ($marcas.ContainsKey($c.id)) { 'x' } else { ' ' }), ($i + 1), $c.id, $c.titulo, $nota) -ForegroundColor $script:Cores[$c.nivel]
        }
    }
    Write-Tela ''
    & $mostra $ids
    Write-Tela ''
    Write-Tela (Select-Texto 'Só o que tiver [x] será aplicado. O resto fica de fora.' 'Only what is marked [x] will be applied. The rest is left out.')
    Write-Tela (Select-Texto '  3,5-9 ou 18.4.2  marca, ou tira a marca' '  3,5-9 or 18.4.2  select, or unselect')
    Write-Tela (Select-Texto '  A                marca todos' '  A                select all')
    Write-Tela (Select-Texto '  N                tira a marca de todos' '  N                unselect all')
    Write-Tela (Select-Texto '  L                mostra a lista de novo' '  L                show the list again')
    Write-Tela (Select-Texto '  Enter            avança' '  Enter            continue')
    Write-Tela (Select-Texto '  0                volta ao início, sem aplicar nada' '  0                back to the start, nothing applied')
    $semSentido = 0
    while ($semSentido -lt 3) {
        $r = "$(Read-Host (Select-Texto "$($marcas.Count) de $($ids.Count) marcado(s)" "$($marcas.Count) of $($ids.Count) selected"))".Trim()
        if ($r -eq '0') { return @() }
        if (-not $r -and $marcas.Count) { return @($ids | Where-Object { $marcas.ContainsKey($_) }) }
        if (-not $r) { $semSentido++; Write-Tela (Select-Texto '  Nada marcado ainda. Marque pelo menos um, ou 0 para voltar.' '  Nothing selected yet. Select at least one, or 0 to go back.') -ForegroundColor Yellow; continue }
        if ($r -eq 'L') { & $mostra $ids; continue }
        if ($r -eq 'N') { $marcas = @{}; $semSentido = 0; continue }
        if ($r -eq 'A') { foreach ($id in $ids) { $marcas[$id] = $true }; $semSentido = 0; continue }
        $lido = ConvertTo-Marca $r $ids
        if ($lido.Estranhos) { $semSentido++; Write-Tela $(if ($script:Ingles) { "  Not in the list: $($lido.Estranhos -join ', '). No selection was changed." } else { "  Não está na lista: $($lido.Estranhos -join ', '). Nenhuma marca mudou." }) -ForegroundColor Yellow; continue }
        $semSentido = 0
        foreach ($id in $lido.Alvos) { if ($marcas.ContainsKey($id)) { $marcas.Remove($id) } else { $marcas[$id] = $true } }
        & $mostra $lido.Alvos
    }
    return @()
}

# As setas precisam de [Console], que o Constrained Language Mode bloqueia. O ISE e a entrada redirecionada também ficam de fora
function Test-Teclado {
    if ("$($ExecutionContext.SessionState.LanguageMode)" -ne 'FullLanguage') { return $false }
    try { return -not ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected) -and [Console]::WindowHeight -ge 8 -and [Console]::WindowWidth -ge 50 }
    catch { return $false }
}

function Read-ListaSeta {
    param([object[]]$Pendentes)
    $total = $Pendentes.Count
    $marcas = @{}; $atual = 0; $topo = 0; $largura = 0; $altura = 0; $recado = ''; $erros = 0
    while ($true) {
        if ($largura -ne [Console]::WindowWidth -or $altura -ne [Console]::WindowHeight) {
            # Primeira vez, ou a janela mudou de tamanho: reserva um bloco novo de linhas e desenha tudo nele
            $largura = [Console]::WindowWidth; $altura = [Console]::WindowHeight
            $visiveis = [math]::Max(1, [math]::Min($total, $altura - 4))
            foreach ($i in 0..($visiveis + 2)) { Write-Host '' }
            $y = [Console]::CursorTop - $visiveis - 2
            $desenhado = @{}
        }
        if ($atual -lt $topo) { $topo = $atual }
        if ($atual -ge $topo + $visiveis) { $topo = $atual - $visiveis + 1 }
        $linhas = @(@{ Texto = (Select-Texto 'Setas: mover   Espaço: marcar   A: todos   N: nenhum   Enter: avançar   Esc: voltar' 'Arrows: move   Space: select   A: all   N: none   Enter: continue   Esc: back'); Cor = 'Cyan' })
        foreach ($i in $topo..($topo + $visiveis - 1)) {
            $c = $Pendentes[$i].Controle
            $inicio = '{0} [{1}] {2,3}  {3,-12} ' -f $(if ($i -eq $atual) { '>' } else { ' ' }), $(if ($marcas.ContainsKey($c.id)) { 'x' } else { ' ' }), ($i + 1), $c.id
            $nota = if ($script:Apontados.ContainsKey($c.id)) { "  <- $(Select-Texto 'análise' 'analysis'): $(Get-Nome $script:Apontados[$c.id])" } else { '' }
            # Em janela estreita quem encolhe é o título, para a nota da análise não sumir
            $cabe = [math]::Max(5, $largura - 1 - $inicio.Length - $nota.Length)
            $titulo = if ($c.titulo.Length -gt $cabe) { $c.titulo.Substring(0, $cabe - 3) + '...' } else { $c.titulo }
            $linhas += @{ Texto = "$inicio$titulo$nota"; Cor = $script:Cores[$c.nivel]; Aqui = ($i -eq $atual) }
        }
        $onde = $(if ($script:Ingles) { "$($marcas.Count) of $total selected. Line $($atual + 1) of $total, $(Get-Nome $Pendentes[$atual].Controle.nivel) level." } else { "$($marcas.Count) de $total marcado(s). Linha $($atual + 1) de $total, nível $($Pendentes[$atual].Controle.nivel)." })
        $linhas += @{ Texto = "$onde $recado"; Cor = $(if ($recado) { 'Yellow' } else { 'White' }) }
        try {
            for ($i = 0; $i -lt $linhas.Count; $i++) {
                $l = $linhas[$i]
                if ($desenhado[$i] -ceq "$($l.Cor)|$($l.Texto)") { continue }
                $desenhado[$i] = "$($l.Cor)|$($l.Texto)"
                $texto = $l.Texto.PadRight($largura - 1).Substring(0, $largura - 1)
                [Console]::SetCursorPosition(0, $y + $i)
                if ($l['Aqui']) { Write-Host $texto -NoNewline -ForegroundColor Black -BackgroundColor $l.Cor } else { Write-Host $texto -NoNewline -ForegroundColor $l.Cor }
            }
            [Console]::SetCursorPosition(3, $y + 1 + $atual - $topo)
        }
        catch {
            # A janela encolheu no meio do desenho, e a linha já não existe: desenha de novo no tamanho atual
            $erros++
            if ($erros -gt 20) { throw }
            $largura = 0
            continue
        }

        $erros = 0
        $recado = ''
        $tecla = [Console]::ReadKey($true)
        switch ("$($tecla.Key)") {
            'UpArrow' { $atual-- }
            'DownArrow' { $atual++ }
            'PageUp' { $atual -= $visiveis }
            'PageDown' { $atual += $visiveis }
            'Home' { $atual = 0 }
            'End' { $atual = $total - 1 }
            'Spacebar' { $id = $Pendentes[$atual].Controle.id; if ($marcas.ContainsKey($id)) { $marcas.Remove($id) } else { $marcas[$id] = $true } }
            'A' { foreach ($p in $Pendentes) { $marcas[$p.Controle.id] = $true } }
            'N' { $marcas = @{} }
        }
        $atual = [math]::Max(0, [math]::Min($total - 1, $atual))
        $volta = $tecla.Key -eq 'Escape' -or $tecla.KeyChar -eq '0'
        if ($tecla.Key -eq 'Enter' -and -not $marcas.Count) { $recado = (Select-Texto 'Nada marcado: use o espaço.' 'Nothing selected: use the space bar.') }
        elseif ($volta -or $tecla.Key -eq 'Enter') {
            [Console]::SetCursorPosition(0, [math]::Min([Console]::BufferHeight - 1, $y + $visiveis + 2))
            if ($volta) { return @() }
            return @($Pendentes | ForEach-Object { $_.Controle.id } | Where-Object { $marcas.ContainsKey($_) })
        }
    }
}

function Read-Marcado {
    param([object[]]$Pendentes)
    $ids = @($Pendentes | ForEach-Object { $_.Controle.id })
    $quebram = @($ids | Where-Object { $script:Apontados[$_] -eq 'deve quebrar' })
    Write-Tela ''
    Write-Tela (Select-Texto 'O que aplicar?' 'What should be applied?') -ForegroundColor Cyan
    Write-Tela $(if ($script:Ingles) { "  [1] All ($($ids.Count))$(if ($quebram) { ". The analysis says these are likely to break something: $($quebram -join ', ')" })" } else { "  [1] Todos ($($ids.Count))$(if ($quebram) { ". A análise diz que deve quebrar algo: $($quebram -join ', ')" })" })
    Write-Tela (Select-Texto '  [2] Escolher na lista' '  [2] Choose from the list')
    Write-Tela (Select-Texto '  [0] Voltar ao início' '  [0] Back to the start')
    $r = Read-Opcao (Select-Texto 'Opção' 'Option') '^[0-2]$'
    if ($r -eq '1') { return $ids }
    if ($r -ne '2') { return @() }

    $marcados = @(if (Test-Teclado) { Read-ListaSeta $Pendentes } else { Read-ListaDigitada $Pendentes })
    $fora = @($ids | Where-Object { $marcados -notcontains $_ })
    if ($marcados -and $fora.Count -lt $marcados.Count) { Write-Tela $(if ($script:Ingles) { "Selected: $($marcados.Count) of $($ids.Count).$(if ($fora) { " Left out: $($fora -join ', ')" })" } else { "Marcados: $($marcados.Count) de $($ids.Count).$(if ($fora) { " Fica de fora: $($fora -join ', ')" })" }) }
    elseif ($marcados) { Write-Tela $(if ($script:Ingles) { "Selected: $($marcados.Count) of $($ids.Count): $($marcados -join ', ')" } else { "Marcados: $($marcados.Count) de $($ids.Count): $($marcados -join ', ')" }) }
    return $marcados
}

# Devolve 'sim', 'nao' ou 'risco' (sem perguntas, mas sem o aceite que o crítico exige).
# O que foi escolhido na tela, em parâmetros. Avaliacao já vem sem os que ficaram de fora
function Get-OpcaoEscolha {
    param([object[]]$Avaliacao, [object[]]$Tudo, [string[]]$SoNiveis)
    $pend = @($Avaliacao | Where-Object { $_.Situacao -eq 'Pendente' })
    # Nível em que nada foi marcado sai do comando: melhor que listar cada controle dele em -Exclude
    $niveis = @($SoNiveis | Where-Object { $n = $_; $script:ModoFull -or @($pend | Where-Object { $_.Controle.nivel -eq $n }) -or -not @($Tudo | Where-Object { $_.Controle.nivel -eq $n -and $_.Situacao -eq 'Pendente' }) })
    $fora = @(Split-Lista $Exclude)
    $fora = @($Tudo | Where-Object { $niveis -contains $_.Controle.nivel -and $fora -contains $_.Controle.id } | ForEach-Object { $_.Controle.id })
    if ($script:ModoFull) { $o = '-Full' }
    elseif ($pend.Count -lt $fora.Count) { $o = "-Control $(@($pend | ForEach-Object { $_.Controle.id }) -join ',')"; $fora = @() }
    else { $o = "-Level $(@($niveis | ForEach-Object { $script:NiveisIngles[$_] }) -join ',')" }
    if ($fora) { $o += " -Exclude $($fora -join ',')" }
    if ($script:ModoFull -or @($pend | Where-Object { $_.Controle.nivel -eq 'critico' })) { $o += ' -AcceptRisk' }
    # O que foi passado ao abrir o script também muda o resultado, e precisa ir junto
    $padrao = @{ Role = 'Auto'; Language = 'Auto'; BackupPath = 'C:\Temp\Hardening' }
    foreach ($nome in 'Role', 'AdministratorName', 'GuestName', 'LegalNoticeTitle', 'LegalNoticeText', 'BackupPath', 'Language') {
        $valor = "$(Get-Variable -Name $nome -ValueOnly)"
        if (-not $valor -or $valor -eq $padrao[$nome]) { continue }
        if ($valor -match '[\s"]') { $valor = """$($valor -replace '"', '\"')""" }
        $o += " -$nome $valor"
    }
    return "-Action Apply $o -Silent"
}

function Show-ComandoEscolha {
    param([object[]]$Avaliacao, [object[]]$Tudo, [string[]]$SoNiveis, [string]$Perfil)
    $opcoes = Get-OpcaoEscolha $Avaliacao $Tudo $SoNiveis
    Write-Tela ''
    Write-Tela $(if ($script:Ingles) { "This selection as a single command, for automation ($($script:Perfis[$Perfil])):" } else { "Esta escolha em um comando só, para automação ($($script:Perfis[$Perfil])):" }) -ForegroundColor Cyan
    Write-Tela ''
    Write-Tela (Get-Comando $opcoes)
    Write-Tela ''
    Write-Tela (Select-Texto '  No ManageEngine, o campo de argumentos leva tudo o que vem depois do nome do script.' '  In ManageEngine, the arguments field takes everything after the script name.')
    Write-Tela $(if ($script:Ingles) { "  It asks nothing: whoever uses -Silent$(if ($opcoes -match ' -AcceptRisk ') { ' and -AcceptRisk' }) already accepts the disclaimer below." } else { "  Ele não pergunta nada: quem usa -Silent$(if ($opcoes -match ' -AcceptRisk ') { ' e -AcceptRisk' }) já aceita o aviso abaixo." })
    if ($opcoes -notmatch ' -Control ') { Write-Tela (Select-Texto '  Em outra máquina, ele aplica também o que lá estiver pendente e aqui já está certo ou não se aplica.' '  On another machine, it also applies what is pending there and is already right, or not applicable, here.') }
}

function Confirm-Aplicacao {
    param([object[]]$Avaliacao, [object[]]$Tudo, [string[]]$SoNiveis, [string]$Perfil)
    $pend = @($Avaliacao | Where-Object { $_.Situacao -eq 'Pendente' })
    $criticos = @($pend | Where-Object { $_.Controle.nivel -eq 'critico' })
    $palavra = 'APPLY'
    if ($script:ModoFull) { Show-AvisoFull $pend; $palavra = 'ACCEPT RISK' }
    else {
        if ($criticos) {
            $palavra = 'CRITICAL'
            Write-Tela $(if ($script:Ingles) { "$($criticos.Count) critical control(s): they may take services down or lock you out. Have another way into the machine." } else { "$($criticos.Count) controle(s) crítico(s): podem derrubar serviço ou travar acesso. Tenha outro meio de entrar na máquina." }) -ForegroundColor Red
        }
        $antes = Get-ProximoNivel $Tudo
        $menor = @($script:Niveis | Where-Object { $n = $_; @($pend | Where-Object { $_.Controle.nivel -eq $n }) })[0]
        if ($antes -and $script:Niveis.IndexOf($antes.Nivel) -lt $script:Niveis.IndexOf($menor)) {
            Write-Tela $(if ($script:Ingles) { "The $(Get-Nome $antes.Nivel) level still has $($antes.Quantos) pending. The gradual path is to finish one level, watch it, and only then move up." } else { "O nível $($antes.Nivel) ainda tem $($antes.Quantos) pendente(s). O caminho gradual é terminar um nível, observar e só então subir." }) -ForegroundColor Yellow
        }
    }
    if (@($pend | Where-Object { $_.Controle.nivel -ne 'baixo' })) { Write-Tela (Select-Texto 'Para saber o que pode quebrar nesta máquina, rode antes o Analyze.' 'To know what may break on this machine, run Analyze first.') -ForegroundColor Yellow }
    Show-Volta $Perfil
    Show-PontoRestauracao
    if ($script:Interativo) { Show-ComandoEscolha $Avaliacao $Tudo $SoNiveis $Perfil }
    Show-Aviso
    if ($Yes) {
        if (($criticos -or $script:ModoFull) -and -not $AcceptRisk) { return 'risco' }
        Write-Registro 'DISCLAIMER' 'marco' $(if ($script:Ingles) { "Disclaimer accepted by parameter. $($script:Aviso -join ' ')" } else { "Aviso de responsabilidade aceito pelo parâmetro. $($script:Aviso -join ' ')" }) ([ordered]@{ result = 'accepted'; by = $(if ($Silent) { '-Silent' } else { '-Yes' }); accept_risk = [bool]$AcceptRisk })
        return 'sim'
    }
    Write-Tela ''
    $certos = @($Avaliacao | Where-Object { $_.Situacao -eq 'Conforme' }).Count
    if ($certos) { Write-Tela $(if ($script:Ingles) { "$certos already right and will not be touched. $(if ($pend.Count -eq 1) { 'Only 1 pending goes in.' } else { "Only the $($pend.Count) pending go in." })" } else { "$certos já estão certos e não serão tocados. $(if ($pend.Count -eq 1) { 'Só 1 pendente entra.' } else { "Só os $($pend.Count) pendentes entram." })" }) }
    $aceitou = (Read-Host $(if ($script:Ingles) { "To accept the disclaimer and apply $($pend.Count) control(s), type $palavra" } else { "Para aceitar o aviso e aplicar $($pend.Count) controle(s), digite $palavra" })) -ceq $palavra
    Write-Registro 'DISCLAIMER' 'marco' $(if ($script:Ingles) { "Disclaimer $(if ($aceitou) { 'accepted' } else { 'not accepted' }) by whoever ran it. $($script:Aviso -join ' ')" } else { "Aviso de responsabilidade $(if ($aceitou) { 'aceito' } else { 'não aceito' }) por quem executou. $($script:Aviso -join ' ')" }) ([ordered]@{ result = $(if ($aceitou) { 'accepted' } else { 'declined' }); by = $palavra })
    if ($aceitou) { return 'sim' }
    return 'nao'
}

function Clear-Saida {
    param([string]$Acao, [string]$Perfil)
    $script:Mensagens = @()
    $script:Cancelado = $false
    $script:Saida = [ordered]@{
        armor = $script:Versao; maquina = $env:COMPUTERNAME; perfil = $Perfil; acao = $Acao.ToLower(); mudou = $false; reiniciar = $false
        aplicados = 0; falhas = 0; pendentes = $null; corrigir_a_mao = $null; adesao_antes = $null; adesao = $null; adesao_proprios = $null; proximo_nivel = $null; backup = $null; relatorio = $null
        gpo = $null; excluir = $null; confirmar = $null
    }
}

function Invoke-Principal {
    $script:ExecutionLog = $null
    $script:LogFalhou = $false
    $script:Interativo = $Action -eq 'Menu'
    $sistema = Get-SistemaLocal
    $perfilEscolhido = if ($Role -eq 'Auto') { $sistema.Perfil } else { $Role.ToLower() }
    Clear-Saida $Action $perfilEscolhido

    Write-Tela "ArmorW $script:Versao - $(Select-Texto 'hardening customizado para Windows, com base no CIS' 'customized Windows hardening, based on CIS')" -ForegroundColor Cyan
    Write-Tela (Select-Texto 'Em homologação: uso em produção ainda não validado.' 'Under testing: not validated for production use yet.') -ForegroundColor Yellow
    Write-Tela "$(Select-Texto 'Máquina:  ' 'Machine:  ') $env:COMPUTERNAME, $($sistema.Nome), build $($sistema.Build)"
    if ($sistema.Home) { Write-Tela "  $(Select-Texto '[aviso]' '[warning]') $(Get-AvisoHome)" -ForegroundColor Yellow }
    # Parâmetro errado aparece antes de qualquer coisa ser criada
    $soNiveis = @(Split-Lista $Level | ForEach-Object { $pedido = $_; $interno = @($script:Niveis | Where-Object { $script:NiveisIngles[$_] -eq $pedido }); if ($interno) { $interno[0] } else { $pedido } })
    $soIds = @(Split-Lista $Control)
    $invalidos = @(Split-Lista $Level | Where-Object { $script:NiveisIngles.Values -notcontains $_ })
    $erro = ''
    if ($Unknown) { $erro = $(if ($script:Ingles) { "This part of the command was not understood: $($Unknown -join ' '). In a list, do not put a space after the comma. Right: -Exclude 2.2.5,2.2.2. Nothing was changed." } else { "Não entendi esta parte do comando: $($Unknown -join ' '). Em lista, não ponha espaço depois da vírgula. Certo: -Exclude 2.2.5,2.2.2. Nada foi alterado." }) }
    elseif ($invalidos) { $erro = $(if ($script:Ingles) { "Invalid level: $($invalidos -join ', '). Use Low, Medium, High or Critical." } else { "Nível inválido: $($invalidos -join ', '). Use Low, Medium, High ou Critical." }) }
    elseif ($Full -and ($soNiveis -or $soIds)) { $erro = (Select-Texto 'Use -Full sozinho, sem -Level nem -Control. Para tirar algum item, use -Exclude.' 'Use -Full alone, without -Level or -Control. To leave an item out, use -Exclude.') }
    elseif ($Yes -and $Action -eq 'Menu') { $erro = (Select-Texto 'Sem perguntas não há modo interativo: diga a ação com -Action.' 'Without questions there is no interactive mode: say the action with -Action.') }
    elseif ($Action -eq 'Menu' -and ($Full -or $soNiveis -or $soIds -or $Backup)) { $erro = (Select-Texto 'Diga também a ação, com -Action. Para escolher na tela, rode sem parâmetros.' 'Say the action too, with -Action. To choose on the screen, run it without parameters.') }
    elseif ($Action -eq 'Apply' -and -not $Full -and -not $soNiveis -and -not $soIds) { $erro = (Select-Texto 'Diga o que aplicar com -Level, -Control ou -Full.' 'Say what to apply with -Level, -Control or -Full.') }
    elseif ($ExportGpo -and $Action -notin 'Analyze', 'Apply') { $erro = (Select-Texto 'Use -ExportGpo com -Action Analyze ou -Action Apply. No modo interativo, ele pergunta.' 'Use -ExportGpo with -Action Analyze or -Action Apply. Interactive mode asks about it.') }
    if ($erro) { Write-Recusa 'BAD_PARAMETER' $erro (Select-Texto 'Rode Get-Help .\ArmorW.ps1 -Detailed para ver os parâmetros.' 'Run Get-Help .\ArmorW.ps1 -Detailed to see the parameters.'); return 2 }

    if (-not (Show-Requisito @(Test-Requisito $perfilEscolhido))) { return 2 }
    $catalogo = Read-Catalogo $perfilEscolhido
    Write-Tela "$(Select-Texto 'Controles:' 'Controls: ') $($catalogo.controles.Count), $(Select-Texto 'para' 'for') $($catalogo.nome)"
    if ($perfilEscolhido -ne $sistema.Perfil) {
        Write-Tela $(if ($script:Ingles) { "  [warning] You chose the controls for $($catalogo.nome), which is not this system. Some controls and values may not fit here: run Analyze first and compare with your scanner." } else { "  [aviso] Você escolheu os controles do $($catalogo.nome), que não é este sistema. Alguns controles e valores podem não servir aqui: rode antes o Analyze e compare com o seu scanner." }) -ForegroundColor Yellow
    }
    Initialize-PastaBackup
    Initialize-Log
    Write-Tela "$(Select-Texto 'Registro: ' 'Log:      ') $script:ExecutionLog"

    if (-not $script:Interativo) { return Invoke-Rodada $Action $catalogo $perfilEscolhido $soNiveis $soIds }

    Show-Aviso
    while ($true) {
        $acao = Read-Acao
        if (-not $acao) { return 0 }
        $null = Invoke-Rodada $acao $catalogo $perfilEscolhido
        if (-not $script:Cancelado) { Write-Tela ''; $null = Read-Host (Select-Texto 'Enter volta ao início' 'Enter goes back to the start') }
    }
}

# Uma ação do começo ao fim, com o início e o resultado no execution.log. O modo interativo chama uma por volta.
function Invoke-Rodada {
    param([string]$Acao, $Catalogo, [string]$Perfil, [string[]]$SoNiveis = @(), [string[]]$SoIds = @())
    Clear-Saida $Acao $Perfil
    $script:ModoFull = [bool]$Full
    $script:UltimoErro = ''
    $script:Comeco = Get-Date
    $script:Escolha = ''; $script:Fora = @(); $script:NoHistorico = $false
    Write-Registro 'START' 'marco' $(if ($script:Ingles) { "Start: $Acao, $(if ($script:Interativo) { 'from interactive mode' } else { 'from parameters' })" } else { "Início: $Acao, $(if ($script:Interativo) { 'pelo modo interativo' } else { 'por parâmetros' })" }) ([ordered]@{
            version = $script:Versao; source = $(if ($script:Interativo) { 'menu' } else { 'parameters' }); user = "$env:USERDOMAIN\$env:USERNAME"; profile = $Perfil
            language = $(Select-Texto 'pt-BR' 'en-US'); powershell = "$($PSVersionTable.PSVersion)"; language_mode = "$($ExecutionContext.SessionState.LanguageMode)"
        })
    $codigo = $null
    try {
        try { $codigo = Invoke-Acao $Acao $Catalogo $Perfil $SoNiveis $SoIds }
        catch {
            Write-Erro (Get-CausaErro $_)
            $codigo = 1
            if ($script:Saida.mudou -and -not $script:NoHistorico) { Save-Execucao -Catalogo $Catalogo -Parou }
        }
    }
    finally {
        # O Ctrl+C não passa pelo catch, só por aqui: o registro precisa dizer que parou no meio
        $s = $script:Saida
        if ($null -eq $codigo -and $s.mudou -and -not $script:NoHistorico) { Save-Execucao -Catalogo $Catalogo -Parou -SoGuardar }
        if ($null -eq $codigo) { $resultado = 'interrupted' } elseif ($script:Cancelado) { $resultado = 'cancelled' } else { $resultado = @('success', 'failure', 'refused')[$codigo] }
        # Em erro a pasta fica: há mensagem que manda abrir um arquivo dela
        if ($resultado -ne 'failure') { Clear-PastaTrabalho }
        $textos = @{
            success = (Select-Texto 'sem falha' 'no failures'); failure = (Select-Texto 'com falha' 'with failures'); cancelled = (Select-Texto 'cancelado, nada foi alterado' 'cancelled, nothing was changed'); refused = (Select-Texto 'recusado, nada foi alterado' 'refused, nothing was changed')
            interrupted = $(if ($s.mudou) { (Select-Texto 'interrompido no meio das mudanças. Rode o Check e, se precisar, restaure o backup' 'interrupted in the middle of the changes. Run Check and, if needed, restore the backup') } else { (Select-Texto 'interrompido, nada foi alterado' 'interrupted, nothing was changed') })
        }
        $contado = $null -ne $codigo -or -not $s.mudou
        Write-Registro 'END' $(if ($resultado -in 'success', 'cancelled') { 'marco' } else { 'erro' }) $(if ($script:Ingles) { "End: $Acao, $($textos[$resultado])" } else { "Fim: $Acao, $($textos[$resultado])" }) ([ordered]@{
                result = $resultado; code = $(if ($null -eq $codigo) { 130 } else { $codigo }); changed = $s.mudou; error = $(if ($resultado -in 'failure', 'refused') { $script:UltimoErro })
                applied = $(if ($contado) { $s.aplicados }); failed = $(if ($contado) { $s.falhas }); adherence_before = $s.adesao_antes; adherence = $s.adesao
                backup = $s.backup; report = $s.relatorio; seconds = [int]((Get-Date) - $script:Comeco).TotalSeconds
            })
    }
    return $codigo
}

function Invoke-Acao {
    param([string]$Acao, $Catalogo, [string]$Perfil, [string[]]$SoNiveis, [string[]]$SoIds)
    if ($Acao -eq 'Restore') { if (Invoke-Restauracao "$(Split-Lista $Backup)" $Catalogo) { return 0 } else { return 1 } }

    # Avalia o catálogo inteiro: a adesão é da máquina, não só do nível escolhido
    $escolhidos = @(Select-Controle $Catalogo $SoNiveis $SoIds @(Split-Lista $Exclude) | ForEach-Object { $_.id })
    $tudo = @(Get-Avaliacao $Catalogo.controles (Get-PastaTrabalho))
    Show-Resumo $tudo
    if ($script:Interativo -and $Acao -ne 'Check') {
        $SoNiveis = @(Read-Nivel $tudo)
        if (-not $SoNiveis) { $script:Cancelado = $true; return 0 }
        $script:ModoFull = $SoNiveis.Count -eq $script:Niveis.Count
    }
    $avaliacao = @($tudo | Where-Object { $escolhidos -contains $_.Controle.id -and (-not $SoNiveis -or $SoNiveis -contains $_.Controle.nivel) })
    $pendentes = @($avaliacao | Where-Object { $_.Situacao -eq 'Pendente' })

    if ($Acao -ne 'Check') { Write-Tela ''; Show-Mudanca $avaliacao }
    if ($script:Interativo -and $Acao -eq 'Apply' -and $pendentes) {
        $marcados = @(Read-Marcado $pendentes)
        if (-not $marcados) { $script:Cancelado = $true; return 0 }
        # Só nesta função e nas que ela chama: o relatório e o resumo do fim tratam como -Exclude o que ficou sem marca
        $Exclude = @($Exclude) + @($pendentes | ForEach-Object { $_.Controle.id } | Where-Object { $marcados -notcontains $_ })
        if ($marcados.Count -lt $pendentes.Count) { $script:ModoFull = $false }
        $avaliacao = @($avaliacao | Where-Object { $Exclude -notcontains $_.Controle.id })
        $pendentes = @($avaliacao | Where-Object { $_.Situacao -eq 'Pendente' })
    }
    $fora = @(Split-Lista $Exclude)
    $fora = @($tudo | Where-Object { $_.Situacao -eq 'Pendente' -and $fora -contains $_.Controle.id } | ForEach-Object { $_.Controle.id })
    $niveis = if ($SoNiveis) { @($SoNiveis | ForEach-Object { $script:NiveisIngles[$_] }) -join ',' } elseif ($SoIds) { '' } else { 'all' }
    Write-Registro 'SELECTION' 'info' $(if ($script:Ingles) { "$($pendentes.Count) pending control(s) selected, $($fora.Count) left out by whoever ran it" } else { "$($pendentes.Count) controle(s) pendente(s) na seleção, $($fora.Count) deixado(s) de fora por quem executou" }) ([ordered]@{ level = $niveis; control = $SoIds -join ','; pending = $pendentes.Count; excluded = $fora -join ',' })

    $script:Saida.adesao = (Get-Adesao $tudo).Pct; $script:Saida.adesao_proprios = (Get-Adesao $tudo -Proprios).Pct
    $script:Saida.pendentes = $pendentes.Count
    $script:Saida.corrigir_a_mao = @($avaliacao | Where-Object { $_.Situacao -eq 'Corrigir à mão' }).Count
    # Como esta execução aparece no relatório do dia: "Apply Low", "Apply Full", "Apply 18.4.2, 18.4.3"
    if ($Acao -ne 'Check') {
        $script:Fora = $fora
        $script:Escolha = if ($script:ModoFull) { 'Full' } elseif ($SoIds.Count -gt 3) { Select-Texto "$($SoIds.Count) controles" "$($SoIds.Count) controls" } elseif ($SoIds) { $SoIds -join ', ' } else { @($SoNiveis | ForEach-Object { $script:NiveisIngles[$_] }) -join ', ' }
    }

    if ($Acao -eq 'Check') {
        $foto = Save-Foto $tudo $Perfil
        $script:Saida.backup = $foto.Nome
        Write-Tela ''
        if ($foto.Nova) { Write-Tela (Select-Texto "Backup salvo em $($foto.Pasta)" "Backup saved to $($foto.Pasta)") -ForegroundColor Green }
        else { Write-Tela (Select-Texto "Nada mudou desde o último Check. O backup continua valendo: $($foto.Pasta)" "Nothing changed since the last Check. The backup is still valid: $($foto.Pasta)") -ForegroundColor Green }
        Write-Tela (Select-Texto '  Se algo der errado depois do Apply, o Restore volta a máquina para este ponto.' '  If something goes wrong after Apply, Restore brings the machine back to this point.')
        Save-Execucao -Agora $tudo -Catalogo $Catalogo -FotoNova:$foto.Nova
        Show-Proximo $tudo
        return 0
    }
    if ($Acao -eq 'Analyze') {
        if ($script:ModoFull -and $pendentes) { Show-AvisoFull $pendentes }
        $fichas = @(if ($pendentes) { Invoke-Analise $pendentes } else { Write-Tela (Select-Texto 'Nada a mudar.' 'Nothing to change.') })
        Save-Execucao -Agora $tudo -Fichas $fichas -Catalogo $Catalogo
        if (Confirm-ModeloGpo) { Export-ModeloGpo $avaliacao $Catalogo }
        Write-Tela (Select-Texto 'Nada foi alterado.' 'Nothing was changed.') -ForegroundColor Cyan
        return 0
    }
    if (Confirm-ModeloGpo) { Export-ModeloGpo $avaliacao $Catalogo }
    if (-not $pendentes) {
        Write-Tela (Select-Texto 'Nada a mudar.' 'Nothing to change.')
        Save-Execucao -Agora $tudo -Catalogo $Catalogo
        return 0
    }
    switch (Confirm-Aplicacao $avaliacao $tudo $SoNiveis $Perfil) {
        'nao' { Write-Tela (Select-Texto 'Cancelado. Nada foi alterado.' 'Cancelled. Nothing was changed.'); $script:Cancelado = $true; return 0 }
        'risco' { Write-Recusa 'RISK_NOT_ACCEPTED' (Select-Texto 'Há controle crítico na seleção, e sem perguntas ele exige o aceite do risco. Nada foi alterado.' 'There is a critical control in the selection, and without questions it requires accepting the risk. Nothing was changed.') (Select-Texto 'Leia o risco de cada um no Analyze e, se concordar, acrescente -AcceptRisk.' 'Read the risk of each one in Analyze and, if you agree, add -AcceptRisk.'); return 2 }
    }
    if (Invoke-Aplicacao $avaliacao $tudo $Perfil $Catalogo) { return 0 } else { return 1 }
}

# Agente de 32 bits abre o PowerShell de 32 bits, que grava política no lugar errado: passa para o de 64.
function Invoke-Versao64 {
    param([hashtable]$Recebidos)
    $lista = @('-NoProfile')
    if ("$(Get-ExecutionPolicy -Scope Process)" -ne 'Undefined') { $lista += '-ExecutionPolicy', "$(Get-ExecutionPolicy -Scope Process)" }
    $lista += '-File', $script:Arquivo
    foreach ($nome in $Recebidos.Keys) {
        if ($Recebidos[$nome] -is [switch]) { if ($Recebidos[$nome]) { $lista += "-$nome" } }
        else { $lista += "-$nome", ((@($Recebidos[$nome]) -join ',') -replace '"', '\"') } # o 5.1 não escapa aspas sozinho
    }
    & (Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe') @lista
}

# --- controles --------------------------------------------------------------------------------

# Um controle por linha, com os campos separados por "|":
#   número | impacto | tipo | escopo | o que grava (JSON) | seção | título | o que pode quebrar | por que existe | à mão
# Os textos vêm em pares, português e inglês. No número, "5.1:w11,ms2022" vale só para esses sistemas.
# Os números de P em diante são controles próprios.
function Get-Tabela {
    return @'
1.1.1:dc2019|baixo|sistema|dominio|[{"chave":"PasswordHistorySize","limite":24,"op":"min","valor":24}]|1.1 Senhas|1.1 Passwords|Guardar o histórico de senhas para barrar repetição|Keep password history to prevent reuse|||Quem pode repetir a senha antiga acaba voltando a ela, e uma senha já vazada volta a valer.|Whoever can reuse the old password ends up going back to it, and an already leaked password works again.||
1.1.1:w11,ms2022,ms2019,ms2016,ms2012|baixo|sistema||[{"chave":"PasswordHistorySize","limite":24,"op":"min","valor":24}]|1.1 Senhas|1.1 Passwords|Guardar o histórico de senhas para barrar repetição|Keep password history to prevent reuse|||Quem pode repetir a senha antiga acaba voltando a ela, e uma senha já vazada volta a valer.|Whoever can reuse the old password ends up going back to it, and an already leaked password works again.||
1.1.2:dc2019|medio|sistema|dominio|[{"chave":"MaximumPasswordAge","limite":365,"op":"max","valor":90}]|1.1 Senhas|1.1 Passwords|Dar prazo de validade à senha|Give passwords an expiry date|Senhas mais velhas que o limite expiram no próximo logon.|Passwords older than the limit expire at the next logon.|Uma senha descoberta sem ninguém perceber só deixa de servir quando é trocada. O prazo limita esse tempo.|A password discovered without anyone noticing only stops working when it is changed. The expiry limits that time.||
1.1.2:ms2016|medio|sistema||[{"chave":"MaximumPasswordAge","limite":365,"op":"max","valor":42}]|1.1 Senhas|1.1 Passwords|Dar prazo de validade à senha|Give passwords an expiry date|Senhas mais velhas que o limite expiram no próximo logon.|Passwords older than the limit expire at the next logon.|Uma senha descoberta sem ninguém perceber só deixa de servir quando é trocada. O prazo limita esse tempo.|A password discovered without anyone noticing only stops working when it is changed. The expiry limits that time.||
1.1.2:ms2019|medio|sistema||[{"chave":"MaximumPasswordAge","limite":365,"op":"max","valor":365}]|1.1 Senhas|1.1 Passwords|Dar prazo de validade à senha|Give passwords an expiry date|Senhas mais velhas que o limite expiram no próximo logon.|Passwords older than the limit expire at the next logon.|Uma senha descoberta sem ninguém perceber só deixa de servir quando é trocada. O prazo limita esse tempo.|A password discovered without anyone noticing only stops working when it is changed. The expiry limits that time.||
1.1.2:w11,ms2022,ms2012|medio|sistema||[{"chave":"MaximumPasswordAge","limite":365,"op":"max","valor":90}]|1.1 Senhas|1.1 Passwords|Dar prazo de validade à senha|Give passwords an expiry date|Senhas mais velhas que o limite expiram no próximo logon.|Passwords older than the limit expire at the next logon.|Uma senha descoberta sem ninguém perceber só deixa de servir quando é trocada. O prazo limita esse tempo.|A password discovered without anyone noticing only stops working when it is changed. The expiry limits that time.||
1.1.3:dc2019|baixo|sistema|dominio|[{"chave":"MinimumPasswordAge","limite":1,"op":"min","valor":1}]|1.1 Senhas|1.1 Passwords|Exigir um dia antes de trocar a senha de novo|Require one day before changing the password again|||Sem um prazo mínimo, dá para trocar a senha várias vezes seguidas no mesmo dia até o histórico aceitar a antiga de novo.|Without a minimum age, the password can be changed several times in one day until the history accepts the old one again.||
1.1.3:w11,ms2022,ms2019,ms2016,ms2012|baixo|sistema||[{"chave":"MinimumPasswordAge","limite":1,"op":"min","valor":1}]|1.1 Senhas|1.1 Passwords|Exigir um dia antes de trocar a senha de novo|Require one day before changing the password again|||Sem um prazo mínimo, dá para trocar a senha várias vezes seguidas no mesmo dia até o histórico aceitar a antiga de novo.|Without a minimum age, the password can be changed several times in one day until the history accepts the old one again.||
1.1.4:dc2019|alto|sistema|dominio|[{"chave":"MinimumPasswordLength","limite":14,"op":"min","valor":14}]|1.1 Senhas|1.1 Passwords|Exigir senha com 14 caracteres ou mais|Require passwords of 14 characters or more|Vale para todo o domínio: na próxima troca, todos precisam de 14 caracteres.|Applies to the whole domain: at the next change, everyone needs 14 characters.|Cada caractere a mais multiplica o trabalho de quem tenta adivinhar ou quebrar a senha. Tamanho pesa mais que símbolo.|Each extra character multiplies the work of guessing or cracking the password. Length matters more than symbols.||
1.1.4:w11,ms2022,ms2019,ms2016,ms2012|medio|sistema||[{"chave":"MinimumPasswordLength","limite":14,"op":"min","valor":14}]|1.1 Senhas|1.1 Passwords|Exigir senha com 14 caracteres ou mais|Require passwords of 14 characters or more|Contas locais precisam de 14 caracteres na próxima troca.|Local accounts need 14 characters at the next change.|Cada caractere a mais multiplica o trabalho de quem tenta adivinhar ou quebrar a senha. Tamanho pesa mais que símbolo.|Each extra character multiplies the work of guessing or cracking the password. Length matters more than symbols.||
1.1.5:dc2019|medio|sistema|dominio|[{"chave":"PasswordComplexity","op":"eq","valor":1}]|1.1 Senhas|1.1 Passwords|Exigir senha com tipos variados de caractere|Require passwords with mixed character types|Afeta a próxima troca de senha.|Affects the next password change.|Impede senhas óbvias, só de letras ou com o nome da pessoa, que são as primeiras testadas num ataque.|Prevents obvious passwords, made only of letters or with the person's name, which are the first ones tried in an attack.||
1.1.5:w11,ms2022,ms2019,ms2016,ms2012|medio|sistema||[{"chave":"PasswordComplexity","op":"eq","valor":1}]|1.1 Senhas|1.1 Passwords|Exigir senha com tipos variados de caractere|Require passwords with mixed character types|Afeta a próxima troca de senha.|Affects the next password change.|Impede senhas óbvias, só de letras ou com o nome da pessoa, que são as primeiras testadas num ataque.|Prevents obvious passwords, made only of letters or with the person's name, which are the first ones tried in an attack.||
1.1.6:dc2019|baixo|sistema|dominio|[{"chave":"ClearTextPassword","op":"eq","valor":0}]|1.1 Senhas|1.1 Passwords|Não guardar senha em formato reversível|Do not store passwords in a reversible format|||Guardar a senha de forma que dê para voltar ao texto original equivale a guardá-la aberta: quem copia a base lê todas.|Storing the password in a way that can be turned back into text is the same as storing it in the clear: whoever copies the database reads them all.||
1.1.6:ms2019,ms2016,ms2012 1.1.7:w11,ms2022|baixo|sistema||[{"chave":"ClearTextPassword","op":"eq","valor":0}]|1.1 Senhas|1.1 Passwords|Não guardar senha em formato reversível|Do not store passwords in a reversible format|||Guardar a senha de forma que dê para voltar ao texto original equivale a guardá-la aberta: quem copia a base lê todas.|Storing the password in a way that can be turned back into text is the same as storing it in the clear: whoever copies the database reads them all.||
1.1.6:w11,ms2022|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\SAM","nome":"RelaxMinimumPasswordLengthLimits","op":"eq","tipo":"REG_DWORD","valor":1}]|1.1 Senhas|1.1 Passwords|Liberar tamanho mínimo de senha acima de 14|Allow a minimum password length above 14|||O Windows antigo só deixava exigir até 14 caracteres. Esta opção libera um mínimo maior para quem quiser usar frases como senha.|Older Windows only let you require up to 14 characters. This option allows a larger minimum for those who want to use passphrases.||
1.2.1:dc2019|medio|sistema|dominio|[{"chave":"LockoutDuration","limite":15,"op":"min","valor":30}]|1.2 Bloqueio de conta|1.2 Account lockout|Manter a conta bloqueada por um tempo após erros de senha|Keep the account locked for a while after password errors|Define quanto tempo a conta fica bloqueada.|Defines how long the account stays locked.|O bloqueio por alguns minutos torna lenta a tentativa de adivinhar senha e se desfaz sozinho, sem chamado para o suporte.|Locking for a few minutes slows down password guessing and undoes itself, with no support ticket.||
1.2.1:ms2019|medio|sistema||[{"chave":"LockoutDuration","limite":15,"op":"min","valor":15}]|1.2 Bloqueio de conta|1.2 Account lockout|Manter a conta bloqueada por um tempo após erros de senha|Keep the account locked for a while after password errors|Define quanto tempo a conta fica bloqueada.|Defines how long the account stays locked.|O bloqueio por alguns minutos torna lenta a tentativa de adivinhar senha e se desfaz sozinho, sem chamado para o suporte.|Locking for a few minutes slows down password guessing and undoes itself, with no support ticket.||
1.2.1:w11,ms2022,ms2016,ms2012|medio|sistema||[{"chave":"LockoutDuration","limite":15,"op":"min","valor":30}]|1.2 Bloqueio de conta|1.2 Account lockout|Manter a conta bloqueada por um tempo após erros de senha|Keep the account locked for a while after password errors|Define quanto tempo a conta fica bloqueada.|Defines how long the account stays locked.|O bloqueio por alguns minutos torna lenta a tentativa de adivinhar senha e se desfaz sozinho, sem chamado para o suporte.|Locking for a few minutes slows down password guessing and undoes itself, with no support ticket.||
1.2.2:dc2019|alto|sistema|dominio|[{"chave":"LockoutBadCount","limite":5,"op":"max","valor":3}]|1.2 Bloqueio de conta|1.2 Account lockout|Bloquear a conta após poucos erros de senha|Lock the account after a few password errors|Serviço ou celular com senha antiga passa a bloquear a conta.|A service or phone with an old password starts locking the account.|Sem limite de erros, um programa pode testar milhares de senhas numa mesma conta até acertar.|With no error limit, a program can try thousands of passwords on the same account until it gets in.||
1.2.2:ms2019,ms2016,ms2012|alto|sistema||[{"chave":"LockoutBadCount","limite":5,"op":"max","valor":5}]|1.2 Bloqueio de conta|1.2 Account lockout|Bloquear a conta após poucos erros de senha|Lock the account after a few password errors|Serviço ou celular com senha antiga passa a bloquear a conta.|A service or phone with an old password starts locking the account.|Sem limite de erros, um programa pode testar milhares de senhas numa mesma conta até acertar.|With no error limit, a program can try thousands of passwords on the same account until it gets in.||
1.2.2:w11,ms2022|alto|sistema||[{"chave":"LockoutBadCount","limite":5,"op":"max","valor":3}]|1.2 Bloqueio de conta|1.2 Account lockout|Bloquear a conta após poucos erros de senha|Lock the account after a few password errors|Serviço ou celular com senha antiga passa a bloquear a conta.|A service or phone with an old password starts locking the account.|Sem limite de erros, um programa pode testar milhares de senhas numa mesma conta até acertar.|With no error limit, a program can try thousands of passwords on the same account until it gets in.||
1.2.3:w11,ms2022,ms2019,ms2016,ms2012|medio|sistema||[{"chave":"AllowAdministratorLockout","op":"eq","valor":1}]|1.2 Bloqueio de conta|1.2 Account lockout|Bloquear também a conta Administrador após erros|Lock the Administrator account after errors too|O Administrador local também passa a ser bloqueado por erro de senha.|The local Administrator can now be locked out by password errors too.|A conta Administrador é a mais visada e, por padrão, podia receber tentativas sem fim. Aqui ela passa a bloquear como as outras.|The Administrator account is the most targeted and, by default, could take endless attempts. Here it locks like the others.||
1.2.4:dc2019|medio|sistema|dominio|[{"chave":"ResetLockoutCount","limite":15,"op":"min","valor":30}]|1.2 Bloqueio de conta|1.2 Account lockout|Demorar para zerar a contagem de erros de senha|Take longer to reset the password error count|Define quando a contagem de erros zera.|Defines when the error count resets.|Se a contagem de erros zera cedo demais, basta o atacante esperar um pouco entre uma tentativa e outra para nunca ser bloqueado.|If the error count resets too soon, an attacker only has to wait a little between attempts to never be locked out.||
1.2.4:ms2019|medio|sistema||[{"chave":"ResetLockoutCount","limite":15,"op":"min","valor":15}]|1.2 Bloqueio de conta|1.2 Account lockout|Demorar para zerar a contagem de erros de senha|Take longer to reset the password error count|Define quando a contagem de erros zera.|Defines when the error count resets.|Se a contagem de erros zera cedo demais, basta o atacante esperar um pouco entre uma tentativa e outra para nunca ser bloqueado.|If the error count resets too soon, an attacker only has to wait a little between attempts to never be locked out.||
1.2.4:w11,ms2022,ms2016,ms2012|medio|sistema||[{"chave":"ResetLockoutCount","limite":15,"op":"min","valor":30}]|1.2 Bloqueio de conta|1.2 Account lockout|Demorar para zerar a contagem de erros de senha|Take longer to reset the password error count|Define quando a contagem de erros zera.|Defines when the error count resets.|Se a contagem de erros zera cedo demais, basta o atacante esperar um pouco entre uma tentativa e outra para nunca ser bloqueado.|If the error count resets too soon, an attacker only has to wait a little between attempts to never be locked out.||
2.2.1|baixo|direito||[{"modo":"conjunto","privilegio":"SeTrustedCredManAccessPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: ler o Gerenciador de Credenciais (ninguém)|Right: read Credential Manager (no one)|||Com este direito, um programa lê as senhas que outras pessoas guardaram no Gerenciador de Credenciais. Nenhuma conta precisa dele.|With this right, a program reads the passwords other people saved in Credential Manager. No account needs it.||
2.2.2:dc2019|critico|direito||[{"modo":"conjunto","privilegio":"SeNetworkLogonRight","sids":["S-1-5-32-544","S-1-5-11","S-1-5-9"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: acessar a máquina pela rede|Right: access the machine over the network|Controla quem alcança o controlador pela rede, inclusive SYSVOL e LDAP.|Controls who reaches the controller over the network, including SYSVOL and LDAP.|Define quem chega à máquina pela rede. Quanto menor a lista, menos contas servem de porta de entrada para pastas e serviços.|Defines who reaches the machine over the network. The shorter the list, the fewer accounts serve as a way in to folders and services.||
2.2.2:w11|alto|direito||[{"modo":"conjunto","privilegio":"SeNetworkLogonRight","sids":["S-1-5-32-544","S-1-5-32-555"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: acessar a máquina pela rede|Right: access the machine over the network|Grupos extras perdem acesso à máquina pela rede.|Extra groups lose network access to the machine.|Define quem chega à máquina pela rede. Quanto menor a lista, menos contas servem de porta de entrada para pastas e serviços.|Defines who reaches the machine over the network. The shorter the list, the fewer accounts serve as a way in to folders and services.||
2.2.3:ms2022,ms2019,ms2016,ms2012|alto|direito||[{"modo":"conjunto","privilegio":"SeNetworkLogonRight","sids":["S-1-5-32-544","S-1-5-11"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: acessar a máquina pela rede|Right: access the machine over the network|Só administradores e usuários autenticados alcançam o servidor pela rede.|Only administrators and authenticated users reach the server over the network.|Define quem chega à máquina pela rede. Quanto menor a lista, menos contas servem de porta de entrada para pastas e serviços.|Defines who reaches the machine over the network. The shorter the list, the fewer accounts serve as a way in to folders and services.||
2.2.3:w11 2.2.4:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|direito||[{"modo":"conjunto","privilegio":"SeTcbPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: agir como parte do sistema (ninguém)|Right: act as part of the system (no one)|||Quem age como parte do sistema pode se passar por qualquer usuário. É poder total, e nenhuma conta comum deve ter.|Whoever acts as part of the system can pose as any user. It is total power, and no ordinary account should have it.||
2.2.4:w11 2.2.6:dc2019|baixo|direito||[{"modo":"conjunto","privilegio":"SeIncreaseQuotaPrivilege","sids":["S-1-5-32-544","S-1-5-19","S-1-5-20"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar a cota de memória dos processos|Right: change the memory quota of processes|||Mudar a cota de memória dos processos permite deixar serviços sem recurso até pararem.|Changing the memory quota of processes makes it possible to starve services until they stop.||
2.2.5:dc2019|alto|direito||[{"modo":"conjunto","privilegio":"SeMachineAccountPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: incluir computadores no domínio|Right: add computers to the domain|Usuários comuns deixam de ingressar máquinas no domínio.|Standard users can no longer join machines to the domain.|Por padrão, qualquer pessoa inclui dez computadores no domínio, o que já serviu para vários ataques.|By default anyone can add ten computers to the domain, which has already been used in several attacks.||
2.2.5:w11|alto|direito||[{"modo":"conjunto","privilegio":"SeInteractiveLogonRight","sids":["S-1-5-32-544","S-1-5-32-545"],"tolerados":["S-1-5-9"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: abrir sessão no teclado da máquina|Right: sign in at the machine keyboard|Controla quem consegue entrar na máquina.|Controls who can sign in to the machine.|Só deve abrir sessão no teclado da máquina quem trabalha nela. Os outros ganham só mais uma chance de explorar falhas locais.|Only those who work on the machine should sign in at its keyboard. For everyone else it is just one more chance to exploit local flaws.||
2.2.6:ms2022,ms2019,ms2016,ms2012|alto|direito||[{"modo":"conjunto","privilegio":"SeIncreaseQuotaPrivilege","sids":["S-1-5-32-544","S-1-5-19","S-1-5-20"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar a cota de memória dos processos|Right: change the memory quota of processes|Conta de serviço criada por SQL Server, IIS ou aplicação costuma ter este direito e o perde.|Service accounts created by SQL Server, IIS or an application often have this right and lose it.|Mudar a cota de memória dos processos permite deixar serviços sem recurso até pararem.|Changing the memory quota of processes makes it possible to starve services until they stop.||
2.2.6:w11 2.2.9:ms2012 2.2.10:ms2022,ms2019,ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeRemoteInteractiveLogonRight","sids":["S-1-5-32-544","S-1-5-32-555"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: entrar por Área de Trabalho Remota|Right: sign in through Remote Desktop|Controla quem entra por Área de Trabalho Remota.|Controls who signs in through Remote Desktop.|A Área de Trabalho Remota é das portas mais atacadas. Restringir quem entra por ela reduz o estrago de uma senha vazada.|Remote Desktop is one of the most attacked doors. Restricting who comes in through it reduces the damage of a leaked password.||
2.2.7:dc2019,ms2012 2.2.8:ms2022,ms2019,ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeInteractiveLogonRight","sids":["S-1-5-32-544"],"tolerados":["S-1-5-9"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: abrir sessão no teclado da máquina|Right: sign in at the machine keyboard|Controla quem consegue entrar na máquina.|Controls who can sign in to the machine.|Só deve abrir sessão no teclado da máquina quem trabalha nela. Os outros ganham só mais uma chance de explorar falhas locais.|Only those who work on the machine should sign in at its keyboard. For everyone else it is just one more chance to exploit local flaws.||
2.2.7:w11 2.2.10:ms2012 2.2.11:dc2019,ms2022,ms2019,ms2016|medio|direito||[{"modo":"conjunto","privilegio":"SeBackupPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: fazer backup de qualquer arquivo|Right: back up any file|Contas de backup fora de Administrators perdem o direito.|Backup accounts outside Administrators lose the right.|Quem faz backup lê qualquer arquivo, mesmo sem permissão nele. Na mão errada, serve para copiar tudo, inclusive a base de senhas.|Whoever makes backups can read any file, even without permission on it. In the wrong hands, that copies everything, including the password database.||
2.2.8:w11 2.2.11:ms2012 2.2.12:dc2019,ms2022,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeSystemtimePrivilege","sids":["S-1-5-32-544","S-1-5-19"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar a hora do sistema|Right: change the system time|||Relógio alterado embaralha os logs, atrapalha uma investigação e derruba a autenticação Kerberos.|A changed clock scrambles the logs, hinders an investigation and breaks Kerberos authentication.||
2.2.9:dc2019|alto|direito||[{"modo":"conjunto","privilegio":"SeRemoteInteractiveLogonRight","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: entrar por Área de Trabalho Remota|Right: sign in through Remote Desktop|Controla quem entra por Área de Trabalho Remota.|Controls who signs in through Remote Desktop.|A Área de Trabalho Remota é das portas mais atacadas. Restringir quem entra por ela reduz o estrago de uma senha vazada.|Remote Desktop is one of the most attacked doors. Restricting who comes in through it reduces the damage of a leaked password.||
2.2.9:w11 2.2.13:dc2019,ms2022,ms2019,ms2012 2.2.14:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeCreatePagefilePrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar arquivo de paginação|Right: create a paging file|||Mexer no arquivo de paginação pode deixar a máquina lenta ou instável, e ele guarda pedaços da memória.|Tampering with the paging file can make the machine slow or unstable, and it holds pieces of memory.||
2.2.10:w11 2.2.14:dc2019,ms2022,ms2019,ms2012 2.2.15:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeCreateTokenPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar token de acesso (ninguém)|Right: create access tokens (no one)|||Quem cria tokens fabrica a própria identidade, com os grupos que quiser. É o caminho direto para virar administrador.|Whoever creates tokens makes up their own identity, with any groups they like. It is the direct path to administrator.||
2.2.11:w11 2.2.15:dc2019,ms2022,ms2019,ms2012 2.2.16:ms2016|medio|direito||[{"modo":"conjunto","privilegio":"SeCreateGlobalPrivilege","sids":["S-1-5-32-544","S-1-5-19","S-1-5-20","S-1-5-6"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar objetos globais|Right: create global objects|Contas de serviço de aplicação podem depender deste direito.|Application service accounts may depend on this right.|Objetos globais são vistos por todas as sessões. Um objeto plantado ali pode enganar programas de outros usuários.|Global objects are seen by every session. An object planted there can fool other users' programs.||
2.2.12:ms2012 2.2.13:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeTimeZonePrivilege","sids":["S-1-5-32-544","S-1-5-19"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar o fuso horário|Right: change the time zone|||Fuso trocado embaralha a hora dos eventos, e a investigação de um incidente depende dela.|A wrong time zone scrambles the time of events, and investigating an incident depends on it.||
2.2.12:w11 2.2.16:dc2019,ms2022,ms2019,ms2012 2.2.17:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeCreatePermanentPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar objetos permanentes (ninguém)|Right: create permanent objects (no one)|||Objetos permanentes do kernel ficam de pé depois que o programa fecha e podem expor dados a quem não deveria vê-los.|Permanent kernel objects stay after the program closes and may expose data to those who should not see it.||
2.2.13:w11 2.2.17:dc2019|medio|direito||[{"modo":"conjunto","privilegio":"SeCreateSymbolicLinkPrivilege","sids":["S-1-5-32-544"],"tolerados":["S-1-5-83-0"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar links simbólicos|Right: create symbolic links|Hyper-V usa este direito para as máquinas virtuais.|Hyper-V uses this right for virtual machines.|Um atalho plantado no lugar certo faz um programa privilegiado gravar ou apagar o arquivo errado.|A shortcut planted in the right place makes a privileged program write or delete the wrong file.||
2.2.14:w11 2.2.19:dc2019,ms2022,ms2019,ms2012 2.2.20:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeDebugPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: depurar programas|Right: debug programs|||Depurar programas dá acesso à memória de qualquer processo. É assim que ferramentas de ataque tiram senhas do LSASS.|Debugging programs gives access to the memory of any process. That is how attack tools take passwords from LSASS.||
2.2.15:w11 2.2.20:dc2019|alto|direito||[{"modo":"inclui","privilegio":"SeDenyNetworkLogonRight","sids":["S-1-5-32-546","S-1-5-113"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar acesso pela rede a convidado e conta local|Deny network access to guests and local accounts|Contas locais deixam de acessar a máquina pela rede.|Local accounts can no longer access the machine over the network.|A negação vence qualquer permissão. Convidado e conta local pela rede são o caminho comum para pular de uma máquina para outra.|A deny beats any permission. Guests and local accounts over the network are the usual way to jump from one machine to another.||
2.2.16:w11 2.2.22:dc2019,ms2022,ms2019,ms2012 2.2.23:ms2016|baixo|direito||[{"modo":"inclui","privilegio":"SeDenyBatchLogonRight","sids":["S-1-5-32-546"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar tarefa agendada a convidado|Deny scheduled tasks to guests|||Convidado não tem motivo para agendar tarefa, e uma tarefa agendada continua rodando depois que a pessoa sai.|Guests have no reason to schedule tasks, and a scheduled task keeps running after the person leaves.||
2.2.17:w11 2.2.23:dc2019,ms2022,ms2019,ms2012 2.2.24:ms2016|baixo|direito||[{"modo":"inclui","privilegio":"SeDenyServiceLogonRight","sids":["S-1-5-32-546"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar serviço rodando como convidado|Deny services running as guest|||Um serviço roda sem ninguém ver e volta a cada reinício. Convidado não deve poder usar esse caminho.|A service runs unseen and comes back at every restart. Guests should not be able to use that path.||
2.2.18:ms2022,ms2019,ms2012 2.2.19:ms2016|medio|direito||[{"modo":"conjunto","privilegio":"SeCreateSymbolicLinkPrivilege","sids":["S-1-5-32-544","S-1-5-83-0"],"tolerados":["S-1-5-83-0"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: criar links simbólicos|Right: create symbolic links|Hyper-V usa este direito para as máquinas virtuais.|Hyper-V uses this right for virtual machines.|Um atalho plantado no lugar certo faz um programa privilegiado gravar ou apagar o arquivo errado.|A shortcut planted in the right place makes a privileged program write or delete the wrong file.||
2.2.18:w11 2.2.24:dc2019,ms2022,ms2019,ms2012 2.2.25:ms2016|baixo|direito||[{"modo":"inclui","privilegio":"SeDenyInteractiveLogonRight","sids":["S-1-5-32-546"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar logon no teclado a convidado|Deny keyboard logon to guests|||Convidado é uma conta sem dono. Negar a entrada local garante que ela não abra sessão nem por engano de configuração.|Guest is an account with no owner. Denying local logon ensures it does not open a session even by a configuration mistake.||
2.2.19:w11 2.2.25:dc2019 2.2.26:ms2022,ms2019,ms2012 2.2.27:ms2016|alto|direito||[{"modo":"inclui","privilegio":"SeDenyRemoteInteractiveLogonRight","sids":["S-1-5-32-546","S-1-5-113"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar Área de Trabalho Remota a convidado e conta local|Deny Remote Desktop to guests and local accounts|Contas locais deixam de entrar por RDP.|Local accounts can no longer sign in over RDP.|Bloqueia a Área de Trabalho Remota para contas que ninguém acompanha, mesmo que entrem num grupo permitido por engano.|Blocks Remote Desktop for accounts no one watches, even if they end up in an allowed group by mistake.||
2.2.20:w11 2.2.28:ms2022,ms2019,ms2012 2.2.29:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeEnableDelegationPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: marcar conta como confiável para delegação|Right: mark accounts as trusted for delegation|||Um serviço com delegação pode agir em nome de quem se conecta a ele. Marcar a conta errada abre caminho até o domínio inteiro.|A service with delegation can act on behalf of whoever connects to it. Marking the wrong account opens the way to the whole domain.||
2.2.21:ms2022,ms2019,ms2012 2.2.22:ms2016|alto|direito||[{"modo":"inclui","privilegio":"SeDenyNetworkLogonRight","sids":["S-1-5-32-546","S-1-5-114"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Negar acesso pela rede a convidado e conta local|Deny network access to guests and local accounts|Conta local administradora não entra mais pela rede. Ansible, ManageEngine e suporte que entram com conta local administradora perdem o acesso.|Local administrator accounts can no longer come in over the network. Ansible, ManageEngine and support that sign in with one lose access.|A negação vence qualquer permissão. Convidado e conta local pela rede são o caminho comum para pular de uma máquina para outra.|A deny beats any permission. Guests and local accounts over the network are the usual way to jump from one machine to another.||
2.2.21:w11 2.2.29:dc2019,ms2022,ms2019,ms2012 2.2.30:ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeRemoteShutdownPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: desligar a máquina de longe|Right: shut the machine down remotely|||Desligar a máquina de longe é uma forma simples de tirar um serviço do ar.|Shutting the machine down remotely is a simple way to take a service offline.||
2.2.22:w11 2.2.30:dc2019,ms2022,ms2019,ms2012 2.2.31:ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeAuditPrivilege","sids":["S-1-5-19","S-1-5-20"],"tolerados":["S-1-5-99-.+"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: gravar no log de segurança|Right: write to the security log|Retira contas extras que hoje geram auditoria (ADFS, IIS, contas de serviço). Identifique o SID antes.|Removes extra accounts that generate audit events today (ADFS, IIS, service accounts). Identify the SID first.|Quem grava no log de segurança pode enchê-lo de registros falsos e esconder o que fez.|Whoever writes to the security log can flood it with false records and hide what they did.||
2.2.23:w11 2.2.31:dc2019|medio|direito||[{"modo":"conjunto","privilegio":"SeImpersonatePrivilege","sids":["S-1-5-32-544","S-1-5-19","S-1-5-20","S-1-5-6"],"tolerados":["S-1-5-99-.+"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: agir em nome de quem se conectou|Right: act on behalf of a connected client|Contas de serviço de aplicação podem depender deste direito.|Application service accounts may depend on this right.|Permite agir como o usuário que se conectou. Muitas técnicas para virar SYSTEM partem deste direito.|Allows acting as the user who connected. Many techniques to become SYSTEM start from this right.||
2.2.24:w11 2.2.33:ms2022,ms2012 2.2.34:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeIncreaseBasePriorityPrivilege","sids":["S-1-5-32-544","S-1-5-90-0"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: aumentar a prioridade de processos|Right: raise process priority|||Um processo com prioridade alta demais toma o processador e trava os outros.|A process with too high a priority takes over the processor and freezes the others.||
2.2.25:w11 2.2.34:ms2022,ms2012 2.2.35:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeLoadDriverPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: carregar e remover drivers|Right: load and unload drivers|||Um driver roda no coração do sistema. Quem carrega um driver mal-intencionado controla a máquina toda.|A driver runs at the heart of the system. Whoever loads a malicious driver controls the whole machine.||
2.2.26:w11 2.2.36:dc2019|medio|direito||[{"modo":"conjunto","privilegio":"SeLockMemoryPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: prender páginas na memória (ninguém)|Right: lock pages in memory (no one)|SQL Server costuma usar este direito.|SQL Server often uses this right.|Prender páginas na memória física pode deixar o resto do sistema sem memória.|Locking pages in physical memory can leave the rest of the system without memory.||
2.2.27:dc2019|baixo|direito||[{"modo":"conjunto","privilegio":"SeEnableDelegationPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: marcar conta como confiável para delegação|Right: mark accounts as trusted for delegation|||Um serviço com delegação pode agir em nome de quem se conecta a ele. Marcar a conta errada abre caminho até o domínio inteiro.|A service with delegation can act on behalf of whoever connects to it. Marking the wrong account opens the way to the whole domain.||
2.2.29:w11 2.2.38:dc2019,ms2022,ms2012 2.2.39:ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeSecurityPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: administrar o log de segurança|Right: manage the security log|||Quem administra o log de segurança pode apagá-lo e sumir com o rastro.|Whoever manages the security log can clear it and erase the trail.||
2.2.30:w11 2.2.39:ms2022,ms2012 2.2.40:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeRelabelPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar o rótulo de integridade (ninguém)|Right: change the integrity label (no one)|||O rótulo de integridade separa o que é confiável do que não é. Rebaixar o de um arquivo expõe o conteúdo a programas menos confiáveis.|The integrity label separates what is trusted from what is not. Lowering a file's label exposes its content to less trusted programs.||
2.2.31:w11 2.2.40:ms2022,ms2012 2.2.41:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeSystemEnvironmentPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: mudar variáveis do firmware|Right: change firmware variables|||As variáveis do firmware controlam a inicialização. Um valor errado impede a máquina de ligar.|Firmware variables control startup. A wrong value prevents the machine from booting.||
2.2.32:ms2022,ms2019,ms2012 2.2.33:ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeImpersonatePrivilege","sids":["S-1-5-32-544","S-1-5-19","S-1-5-20","S-1-5-6"],"tolerados":["S-1-5-99-.+","S-1-5-32-568"]}]|2.2 Direitos de usuário|2.2 User rights|Direito: agir em nome de quem se conectou|Right: act on behalf of a connected client|Conta de serviço criada por SQL Server, IIS ou aplicação costuma ter este direito e o perde. Em servidor IIS, acrescente IIS_IUSRS à GPO.|Service accounts created by SQL Server, IIS or an application often have this right and lose it. On IIS servers, add IIS_IUSRS to the GPO.|Permite agir como o usuário que se conectou. Muitas técnicas para virar SYSTEM partem deste direito.|Allows acting as the user who connected. Many techniques to become SYSTEM start from this right.||
2.2.32:w11 2.2.42:dc2019|baixo|direito||[{"modo":"conjunto","privilegio":"SeManageVolumePrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: fazer manutenção de volumes|Right: perform volume maintenance|||O acesso direto ao volume ignora as permissões dos arquivos: dá para ler ou estragar dados de qualquer um.|Direct access to the volume ignores file permissions: anyone's data can be read or damaged.||
2.2.33:w11 2.2.42:ms2022,ms2012 2.2.43:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeProfileSingleProcessPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: medir um processo|Right: profile a process|||Observar um processo de perto mostra como ele funciona e o que há instalado, o que ajuda a planejar um ataque.|Watching a process closely shows how it works and what is installed, which helps plan an attack.||
2.2.34:w11 2.2.43:ms2022,ms2012 2.2.44:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeSystemProfilePrivilege","sids":["S-1-5-32-544","S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: medir o desempenho do sistema|Right: profile system performance|||A medição do sistema inteiro revela quais programas e defesas estão rodando.|Measuring the whole system reveals which programs and defenses are running.||
2.2.35:ms2022,ms2012 2.2.36:ms2019,ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeLockMemoryPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: prender páginas na memória (ninguém)|Right: lock pages in memory (no one)|Conta de serviço criada por SQL Server, IIS ou aplicação costuma ter este direito e o perde.|Service accounts created by SQL Server, IIS or an application often have this right and lose it.|Prender páginas na memória física pode deixar o resto do sistema sem memória.|Locking pages in physical memory can leave the rest of the system without memory.||
2.2.35:w11 2.2.45:dc2019|medio|direito||[{"modo":"conjunto","privilegio":"SeAssignPrimaryTokenPrivilege","sids":["S-1-5-19","S-1-5-20"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: trocar o token de um processo|Right: replace the token of a process|Contas de serviço de aplicação podem depender deste direito.|Application service accounts may depend on this right.|Trocar o token de um processo permite iniciar programas com a identidade de outra conta.|Replacing the token of a process makes it possible to start programs with another account's identity.||
2.2.36:w11 2.2.45:ms2022,ms2012 2.2.46:dc2019,ms2019,ms2016|medio|direito||[{"modo":"conjunto","privilegio":"SeRestorePrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: restaurar qualquer arquivo|Right: restore any file|Contas de backup fora de Administrators perdem o direito.|Backup accounts outside Administrators lose the right.|Quem restaura arquivos grava por cima de qualquer um, até dos que são do sistema, sem precisar de permissão.|Whoever restores files writes over any of them, even system files, without needing permission.||
2.2.37:w11|medio|direito||[{"modo":"conjunto","privilegio":"SeShutdownPrivilege","sids":["S-1-5-32-544","S-1-5-32-545"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: desligar o sistema|Right: shut down the system|Operadores de cópia deixam de poder desligar a máquina.|Backup operators can no longer shut the machine down.|Só deve desligar a máquina quem trabalha nela. Num servidor, um desligamento sem aviso para o serviço de todos.|Only those who work on the machine should shut it down. On a server, an unannounced shutdown stops everyone's service.||
2.2.38:w11 2.2.48:ms2022,ms2012 2.2.49:dc2019,ms2019,ms2016|baixo|direito||[{"modo":"conjunto","privilegio":"SeTakeOwnershipPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: tomar posse de arquivos|Right: take ownership of files|||Quem vira dono de um arquivo pode mudar as permissões dele e ler o conteúdo.|Whoever becomes the owner of a file can change its permissions and read its content.||
2.2.41:ms2022,ms2012 2.2.42:ms2019,ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeManageVolumePrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: fazer manutenção de volumes|Right: perform volume maintenance|Conta de serviço criada por SQL Server, IIS ou aplicação costuma ter este direito e o perde.|Service accounts created by SQL Server, IIS or an application often have this right and lose it.|O acesso direto ao volume ignora as permissões dos arquivos: dá para ler ou estragar dados de qualquer um.|Direct access to the volume ignores file permissions: anyone's data can be read or damaged.||
2.2.44:ms2022,ms2012 2.2.45:ms2019,ms2016|alto|direito||[{"modo":"conjunto","privilegio":"SeAssignPrimaryTokenPrivilege","sids":["S-1-5-19","S-1-5-20"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: trocar o token de um processo|Right: replace the token of a process|Conta de serviço criada por SQL Server, IIS ou aplicação costuma ter este direito e o perde.|Service accounts created by SQL Server, IIS or an application often have this right and lose it.|Trocar o token de um processo permite iniciar programas com a identidade de outra conta.|Replacing the token of a process makes it possible to start programs with another account's identity.||
2.2.46:ms2022,ms2012 2.2.47:dc2019,ms2019,ms2016|medio|direito||[{"modo":"conjunto","privilegio":"SeShutdownPrivilege","sids":["S-1-5-32-544"],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: desligar o sistema|Right: shut down the system|Operadores de cópia deixam de poder desligar a máquina.|Backup operators can no longer shut the machine down.|Só deve desligar a máquina quem trabalha nela. Num servidor, um desligamento sem aviso para o serviço de todos.|Only those who work on the machine should shut it down. On a server, an unannounced shutdown stops everyone's service.||
2.2.48:dc2019|baixo|direito||[{"modo":"conjunto","privilegio":"SeSyncAgentPrivilege","sids":[],"tolerados":[]}]|2.2 Direitos de usuário|2.2 User rights|Direito: sincronizar o diretório (ninguém)|Right: synchronize the directory (no one)|||Quem sincroniza o diretório lê todos os objetos, inclusive os protegidos. Nenhuma conta precisa disso.|Whoever synchronizes the directory reads every object, including protected ones. No account needs that.||
2.3.1.1:ms2016,ms2012|medio|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"NoConnectedUser","op":"eq","tipo":"REG_DWORD","valor":3}]|2.3 Opções de segurança|2.3 Security options|Barrar conta pessoal Microsoft no servidor|Block personal Microsoft accounts on the server|Ninguém entra na máquina com conta pessoal Microsoft.|No one signs in to the machine with a personal Microsoft account.|Uma conta pessoal entra e sincroniza dados fora do controle da empresa, sem as regras de senha dela.|A personal account signs in and syncs data outside the company's control, without its password rules.||
2.3.1.1:w11,ms2022,ms2019 2.3.1.2:ms2016,ms2012|baixo|sistema||[{"chave":"EnableGuestAccount","op":"eq","valor":0}]|2.3 Opções de segurança|2.3 Security options|Desativar a conta Convidado|Disable the Guest account|||A conta Convidado entra sem senha e sem dono. Ninguém responde pelo que ela faz.|The Guest account signs in with no password and no owner. No one answers for what it does.||
2.3.1.2:w11,dc2019,ms2022,ms2019 2.3.1.3:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"LimitBlankPasswordUse","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Limitar conta sem senha ao teclado da máquina|Limit accounts without a password to the machine keyboard|||Se existir uma conta local sem senha, ela só funciona no teclado da máquina, nunca pela rede.|If a local account without a password exists, it only works at the machine keyboard, never over the network.||
2.3.1.3:dc2019|alto|sistema||[{"chave":"NewAdministratorName","op":"diferente","parametro":"NewAdministratorName","proibido":"Administrator","valor":null}]|2.3 Opções de segurança|2.3 Security options|Dar outro nome à conta Administrador|Rename the Administrator account|É o Administrator do domínio: scripts e serviços que usam o nome param.|This is the domain Administrator: scripts and services that use the name stop.|O nome padrão entrega metade do trabalho a quem tenta adivinhar a senha. Com outro nome, ataques automáticos erram o alvo.|The default name does half the work for whoever is guessing the password. With another name, automated attacks miss the target.||
2.3.1.3:w11,ms2022,ms2019 2.3.1.4:ms2016,ms2012|medio|sistema||[{"chave":"NewAdministratorName","op":"diferente","parametro":"NewAdministratorName","proibido":"Administrator","valor":null}]|2.3 Opções de segurança|2.3 Security options|Dar outro nome à conta Administrador|Rename the Administrator account|Scripts que usam o nome da conta local param.|Scripts that use the local account name stop.|O nome padrão entrega metade do trabalho a quem tenta adivinhar a senha. Com outro nome, ataques automáticos erram o alvo.|The default name does half the work for whoever is guessing the password. With another name, automated attacks miss the target.||
2.3.1.4:w11,dc2019,ms2022,ms2019 2.3.1.5:ms2016,ms2012|baixo|sistema||[{"chave":"NewGuestName","op":"diferente","parametro":"NewGuestName","proibido":"Guest","valor":null}]|2.3 Opções de segurança|2.3 Security options|Dar outro nome à conta Convidado|Rename the Guest account|||É outro nome que todo atacante conhece. Trocar tira a conta das listas prontas.|It is another name every attacker knows. Changing it takes the account off the ready-made lists.||
2.3.2.1|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"SCENoApplyLegacyAuditPolicy","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Fazer valer a auditoria por subcategoria|Make subcategory auditing take effect|||Sem isto, uma GPO antiga por categoria apaga a auditoria detalhada por subcategoria, e os logs ficam pobres sem aviso.|Without this, an old category-level GPO wipes the detailed subcategory auditing, and the logs become poor without warning.||
2.3.2.2:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\LSA","nome":"CrashOnAuditFail","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Não desligar a máquina quando o log encher|Do not shut the machine down when the log is full|||Desligar a máquina quando o log enche transforma um disco cheio em serviço parado. Um atacante poderia provocar isso de propósito.|Shutting the machine down when the log fills up turns a full disk into a stopped service. An attacker could cause that on purpose.||
2.3.2.2:w11|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"CrashOnAuditFail","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Não desligar a máquina quando o log encher|Do not shut the machine down when the log is full|||Desligar a máquina quando o log enche transforma um disco cheio em serviço parado. Um atacante poderia provocar isso de propósito.|Shutting the machine down when the log fills up turns a full disk into a stopped service. An attacker could cause that on purpose.||
2.3.4.1:dc2019,ms2022,ms2019,ms2016 2.3.4.2:ms2012|medio|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Print\\Providers\\LanMan Print Services\\Servers","nome":"AddPrinterDrivers","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Usuário comum não instala driver de impressora|Standard users do not install printer drivers|Só administradores instalam driver de impressora.|Only administrators install printer drivers.|Um driver falso de impressora instala código com poder de sistema. Num servidor, só administrador instala.|A fake printer driver installs code with system power. On a server, only administrators install.||
2.3.4.1:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","nome":"AllocateDASD","op":"eq","tipo":"REG_SZ","valor":"0"}]|2.3 Opções de segurança|2.3 Security options|Só administrador formata e ejeta mídia|Only administrators format and eject media|||Quem formata ou ejeta um disco removível pode levar dados embora ou apagar o que havia nele.|Whoever formats or ejects a removable drive can take data away or erase what was on it.||
2.3.5.1:dc2019|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"SubmitControl","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Controlador: operador de servidor não agenda tarefa|Controller: server operators do not schedule tasks|||Agendar tarefa no controlador equivale a administrar o domínio. Operador de servidor não deve poder.|Scheduling tasks on the controller is the same as administering the domain. Server operators should not be able to.||
2.3.5.2:dc2019|alto|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"vulnerablechannelallowlist","op":"ausente","tipo":"REG_SZ","valor":null}]|2.3 Opções de segurança|2.3 Security options|Controlador: nenhuma exceção ao Netlogon seguro|Controller: no exception to secure Netlogon|Equipamento listado como exceção no Netlogon deixa de autenticar.|Equipment listed as a Netlogon exception stops authenticating.|Abrir exceção para conexão Netlogon insegura traz de volta a falha Zerologon.|Allowing an exception for insecure Netlogon connections brings the Zerologon flaw back.||
2.3.5.3:dc2019|critico|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters","nome":"LdapEnforceChannelBinding","op":"eq","tipo":"REG_DWORD","valor":2}]|2.3 Opções de segurança|2.3 Security options|Controlador: exigir vínculo do LDAP com o canal TLS|Controller: require LDAP binding to the TLS channel|Aplicações que usam LDAPS sem channel binding param de autenticar.|Applications that use LDAPS without channel binding stop authenticating.|Amarra a autenticação ao canal TLS, para ninguém repassá-la a outro servidor.|Ties authentication to the TLS channel, so no one can relay it to another server.||
2.3.5.4:dc2019|critico|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\NTDS\\Parameters","nome":"LDAPServerIntegrity","op":"eq","tipo":"REG_DWORD","valor":2}]|2.3 Opções de segurança|2.3 Security options|Controlador: exigir assinatura no LDAP|Controller: require LDAP signing|Aplicações com LDAP simples sem assinatura param de autenticar.|Applications with simple, unsigned LDAP stop authenticating.|O controlador recusa LDAP sem assinatura, que permite alterar pedidos em nome de um administrador.|The controller refuses unsigned LDAP, which allows requests to be altered on behalf of an administrator.||
2.3.5.5:dc2019|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"RefusePasswordChange","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Controlador: aceitar a troca de senha das máquinas|Controller: accept machine password changes|||O controlador precisa aceitar a troca de senha das máquinas, ou elas ficam com a mesma para sempre.|The controller must accept machine password changes, or they keep the same one forever.||
2.3.6.1|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"RequireSignOrSeal","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Exigir canal protegido com o controlador de domínio|Require a protected channel with the domain controller|||O canal entre a máquina e o controlador leva logons e senhas. Sem proteção obrigatória, dá para ler ou alterar no caminho.|The channel between the machine and the controller carries logons and passwords. Without mandatory protection, it can be read or altered on the way.||
2.3.6.2|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"SealSecureChannel","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Cifrar o canal com o controlador quando der|Encrypt the channel with the controller when possible|||Pede cifra no canal com o controlador sempre que o outro lado aceitar.|Asks for encryption on the channel with the controller whenever the other side accepts it.||
2.3.6.3|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"SignSecureChannel","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Assinar o canal com o controlador quando der|Sign the channel with the controller when possible|||A assinatura mostra se alguém mexeu na conversa entre a máquina e o controlador.|Signing shows whether anyone tampered with the conversation between the machine and the controller.||
2.3.6.4|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"DisablePasswordChange","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Manter a troca da senha da conta da máquina|Keep the machine account password changing|||A conta da máquina também tem senha. Se ela nunca muda, uma cópia antiga serve para se passar pelo computador.|The machine account has a password too. If it never changes, an old copy can be used to pose as the computer.||
2.3.6.5|medio|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","limite":30,"nome":"MaximumPasswordAge","op":"max","tipo":"REG_DWORD","valor":30}]|2.3 Opções de segurança|2.3 Security options|Trocar a senha da máquina a cada 30 dias|Change the machine password every 30 days|Senhas mais velhas que o limite expiram no próximo logon.|Passwords older than the limit expire at the next logon.|A troca automática da senha da máquina, a cada mês, limita por quanto tempo uma cópia roubada serve.|Changing the machine password automatically every month limits how long a stolen copy works.||
2.3.6.6|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"RequireStrongKey","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Exigir chave forte na sessão com o controlador|Require a strong session key with the controller|||Chaves curtas de sessão podem ser quebradas por quem gravou o tráfego. Exige a de 128 bits.|Short session keys can be broken by whoever recorded the traffic. Requires the 128-bit one.||
2.3.7.1:ms2016,ms2012 2.3.7.2:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"DontDisplayLastUserName","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Esconder o último usuário na tela de logon|Hide the last user on the logon screen|É preciso digitar o usuário a cada logon.|The user name has to be typed at every logon.|O nome do último usuário na tela dá um alvo certo a quem passa pela máquina.|The last user's name on the screen gives a sure target to whoever walks past the machine.||
2.3.7.2:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"DisableCAD","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Exigir Ctrl+Alt+Del para entrar|Require Ctrl+Alt+Del to sign in|||Só o Windows responde a Ctrl+Alt+Del. Uma tela de login falsa não consegue imitar isso.|Only Windows responds to Ctrl+Alt+Del. A fake login screen cannot imitate that.||
2.3.7.3|medio|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","limite":900,"nome":"InactivityTimeoutSecs","op":"max","tipo":"REG_DWORD","valor":900}]|2.3 Opções de segurança|2.3 Security options|Bloquear a tela após 15 minutos parada|Lock the screen after 15 idle minutes|A sessão bloqueia após 15 minutos parada.|The session locks after 15 idle minutes.|Uma tela aberta sem ninguém por perto é a sessão da pessoa à disposição de qualquer um.|An unlocked screen with no one around is that person's session at anyone's disposal.||
2.3.7.4|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"LegalNoticeText","op":"existe","parametro":"LegalNoticeText","tipo":"REG_SZ","valor":null}]|2.3 Opções de segurança|2.3 Security options|Mostrar texto de aviso antes do logon|Show a warning text before logon|||Avisar que o acesso é restrito e monitorado ajuda a empresa a responsabilizar quem entra sem autorização.|Warning that access is restricted and monitored helps the company hold unauthorized visitors accountable.||
2.3.7.5|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"LegalNoticeCaption","op":"existe","parametro":"LegalNoticeCaption","tipo":"REG_SZ","valor":null}]|2.3 Opções de segurança|2.3 Security options|Mostrar título no aviso de logon|Show a title in the logon warning|||O título faz o aviso de acesso ser notado antes do logon.|The title makes the access warning noticeable before logon.||
2.3.7.7|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","maximo":14,"minimo":5,"nome":"PasswordExpiryWarning","op":"faixa","tipo":"REG_DWORD","valor":14}]|2.3 Opções de segurança|2.3 Security options|Avisar antes de a senha vencer|Warn before the password expires|||Quem é avisado com antecedência troca a senha com calma. Na pressa, sai uma senha fraca ou um chamado.|Whoever is warned in advance changes the password calmly. In a hurry, the result is a weak password or a support ticket.||
2.3.7.8:ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","nome":"ForceUnlockLogon","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Consultar o controlador para desbloquear a tela|Ask the controller before unlocking the screen|||Uma conta desligada no domínio continuaria desbloqueando a tela com a senha guardada. Aqui o controlador é consultado.|An account disabled in the domain would keep unlocking the screen with the stored password. Here the controller is asked.||
2.3.7.8:w11 2.3.7.9:ms2019,ms2016,ms2012|baixo|registro||[{"aceitos":["1","2","3"],"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","nome":"ScRemoveOption","op":"em","tipo":"REG_SZ","valor":"1"}]|2.3 Opções de segurança|2.3 Security options|Bloquear a sessão ao retirar o cartão inteligente|Lock the session when the smart card is removed|||Se tirar o cartão da leitora não bloqueia a tela, a sessão continua aberta com a pessoa longe.|If removing the card from the reader does not lock the screen, the session stays open while the person is away.||
2.3.7.9:dc2019,ms2022|baixo|registro||[{"aceitos":["1","2","3"],"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","nome":"ScRemoveOption","op":"em","tipo":"REG_SZ","valor":"2"}]|2.3 Opções de segurança|2.3 Security options|Bloquear a sessão ao retirar o cartão inteligente|Lock the session when the smart card is removed|||Se tirar o cartão da leitora não bloqueia a tela, a sessão continua aberta com a pessoa longe.|If removing the card from the reader does not lock the screen, the session stays open while the person is away.||
2.3.8.1|alto|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters","nome":"RequireSecuritySignature","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Exigir assinatura SMB quando a máquina é cliente|Require SMB signing when the machine is the client|Aparelho sem assinatura SMB deixa de conectar.|Devices without SMB signing stop connecting.|Sem assinatura, alguém no meio do caminho altera os arquivos ou reaproveita a autenticação noutro servidor (relay).|Without signing, someone in the middle can alter files or reuse the authentication on another server (relay).||
2.3.8.2:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters","nome":"EnableSecuritySignature","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Assinar o SMB quando o servidor aceitar|Sign SMB when the server accepts it|||Quando os dois lados sabem assinar, ninguém no meio do caminho muda os arquivos sem ser percebido.|When both sides can sign, no one in the middle changes files without being noticed.||
2.3.8.2:w11,dc2019,ms2022,ms2019 2.3.8.3:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters","nome":"EnablePlainTextPassword","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Não mandar senha aberta a servidor SMB|Do not send clear-text passwords to SMB servers|||Impede que o Windows mande a senha aberta a um servidor de arquivos antigo que não entende cifra.|Prevents Windows from sending the password in the clear to an old file server that does not support encryption.||
2.3.9.1:dc2019|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","limite":15,"nome":"AutoDisconnect","op":"max","tipo":"REG_DWORD","valor":10}]|2.3 Opções de segurança|2.3 Security options|Encerrar sessão SMB parada|Close idle SMB sessions|||Sessões paradas ocupam recurso do servidor, e muitas delas juntas podem deixá-lo sem atender.|Idle sessions take up server resources, and many of them together can leave it unable to respond.||
2.3.9.1:w11,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","limite":15,"nome":"AutoDisconnect","op":"max","tipo":"REG_DWORD","valor":15}]|2.3 Opções de segurança|2.3 Security options|Encerrar sessão SMB parada|Close idle SMB sessions|||Sessões paradas ocupam recurso do servidor, e muitas delas juntas podem deixá-lo sem atender.|Idle sessions take up server resources, and many of them together can leave it unable to respond.||
2.3.9.2|alto|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"RequireSecuritySignature","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Exigir assinatura SMB quando a máquina é servidor|Require SMB signing when the machine is the server|Aparelho sem assinatura SMB deixa de conectar.|Devices without SMB signing stop connecting.|O servidor passa a recusar conversa sem assinatura, o que barra o ataque de relay contra as pastas compartilhadas.|The server starts refusing unsigned conversations, which stops relay attacks against shared folders.||
2.3.9.3:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"EnableSecuritySignature","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Assinar o SMB quando o cliente aceitar|Sign SMB when the client accepts it|||O servidor oferece a assinatura a quem sabe usar, sem recusar aparelho antigo que não sabe.|The server offers signing to whoever supports it, without refusing old devices that do not.||
2.3.9.3:w11,dc2019,ms2022,ms2019 2.3.9.4:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"enableforcedlogoff","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Derrubar conexão SMB fora do horário de logon|Drop SMB connections outside logon hours|||Se a conta tem horário permitido, a conexão com as pastas deve cair quando ele acaba.|If the account has allowed hours, the connection to the folders should drop when they end.||
2.3.9.4:w11,ms2022,ms2019 2.3.9.5:ms2016,ms2012|medio|registro||[{"aceitos":[1,2],"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"SMBServerNameHardeningLevel","op":"em","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Conferir o nome do servidor (SPN) no SMB|Check the server name (SPN) in SMB|Acesso por apelido de DNS (CNAME) sem SPN correspondente falha.|Access through a DNS alias (CNAME) without a matching SPN fails.|O servidor confere se o cliente queria mesmo falar com ele, o que atrapalha quem repassa uma autenticação roubada.|The server checks whether the client really meant to talk to it, which hinders whoever relays stolen authentication.||
2.3.10.1|baixo|sistema||[{"chave":"LSAAnonymousNameLookup","op":"eq","valor":0}]|2.3 Opções de segurança|2.3 Security options|Impedir consulta anônima de SID e nome|Prevent anonymous SID and name lookup|||Sem isto, qualquer um descobre o nome da conta Administrador pelo SID, mesmo renomeada.|Without this, anyone finds the name of the Administrator account by its SID, even when renamed.||
2.3.10.2:w11,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"RestrictAnonymousSAM","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Esconder a lista de contas de quem é anônimo|Hide the account list from anonymous users|||A lista de contas da máquina, dada a quem nem se identificou, é o ponto de partida para testar senhas.|The machine's account list, given to someone who has not even identified themselves, is the starting point for testing passwords.||
2.3.10.3:w11,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"RestrictAnonymous","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Esconder contas e compartilhamentos de quem é anônimo|Hide accounts and shares from anonymous users|||Além das contas, esconde os compartilhamentos de quem se conecta sem se identificar.|Besides the accounts, hides the shares from whoever connects without identifying themselves.||
2.3.10.4:w11|medio|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"DisableDomainCreds","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Não guardar senhas de rede no Windows|Do not store network passwords in Windows|O Windows deixa de guardar senhas de rede; tarefa agendada com senha salva para.|Windows no longer stores network passwords; scheduled tasks with a saved password stop.|Senhas guardadas no Windows para outros servidores podem ser usadas por um programa malicioso rodando como a pessoa.|Passwords stored in Windows for other servers can be used by a malicious program running as the person.||
2.3.10.5|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"EveryoneIncludesAnonymous","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Deixar o anônimo fora do grupo Todos|Keep anonymous users out of the Everyone group|||Muita pasta é liberada para Todos. Se o anônimo entra nesse grupo, ela fica aberta a quem nem tem conta.|Many folders are open to Everyone. If anonymous users are in that group, those folders are open to people without an account.||
2.3.10.6:dc2019|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"NullSessionPipes","op":"sublista","tipo":"REG_MULTI_SZ","valor":["LSARPC","NETLOGON","SAMR"]}]|2.3 Opções de segurança|2.3 Security options|Limitar os pipes abertos a anônimos|Limit the pipes open to anonymous users|||Cada pipe nesta lista responde sem pedir identificação. Só fica o que o papel da máquina exige.|Each pipe on this list answers without asking for identification. Only what the machine's role requires stays.||
2.3.10.6:w11 2.3.10.7:ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"NullSessionPipes","op":"sublista","tipo":"REG_MULTI_SZ","valor":[]}]|2.3 Opções de segurança|2.3 Security options|Limitar os pipes abertos a anônimos|Limit the pipes open to anonymous users|||Cada pipe nesta lista responde sem pedir identificação. Só fica o que o papel da máquina exige.|Each pipe on this list answers without asking for identification. Only what the machine's role requires stays.||
2.3.10.7:w11 2.3.10.8:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedExactPaths","nome":"Machine","op":"sublista","tipo":"REG_MULTI_SZ","valor":["System\\CurrentControlSet\\Control\\ProductOptions","System\\CurrentControlSet\\Control\\Server Applications","Software\\Microsoft\\Windows NT\\CurrentVersion"]}]|2.3 Opções de segurança|2.3 Security options|Limitar caminhos do registro lidos pela rede|Limit registry paths readable over the network|||Lista os pontos do registro que podem ser lidos de longe. Um caminho a mais pode revelar a configuração da máquina.|Lists the registry points that can be read remotely. One path too many may reveal the machine's configuration.||
2.3.10.8:w11 2.3.10.9:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\SecurePipeServers\\Winreg\\AllowedPaths","nome":"Machine","op":"sublista","tipo":"REG_MULTI_SZ","valor":["System\\CurrentControlSet\\Control\\Print\\Printers","System\\CurrentControlSet\\Services\\Eventlog","Software\\Microsoft\\OLAP Server","Software\\Microsoft\\Windows NT\\CurrentVersion\\Print","Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows","System\\CurrentControlSet\\Control\\ContentIndex","System\\CurrentControlSet\\Control\\Terminal Server","System\\CurrentControlSet\\Control\\Terminal Server\\UserConfig","System\\CurrentControlSet\\Control\\Terminal Server\\DefaultUserConfiguration","Software\\Microsoft\\Windows NT\\CurrentVersion\\Perflib","System\\CurrentControlSet\\Services\\SysmonLog"]}]|2.3 Opções de segurança|2.3 Security options|Limitar ramos do registro lidos pela rede|Limit registry branches readable over the network|||O mesmo cuidado, para os ramos do registro com tudo o que há dentro deles.|The same care, for registry branches with everything inside them.||
2.3.10.9:w11 2.3.10.10:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"RestrictNullSessAccess","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Barrar anônimo em pipes e compartilhamentos|Block anonymous users on pipes and shares|||Pastas e pipes deixam de atender conexões anônimas, a não ser as que estiverem numa lista explícita.|Folders and pipes no longer serve anonymous connections, except those on an explicit list.||
2.3.10.10:w11 2.3.10.11:ms2022,ms2019,ms2016,ms2012|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","nome":"restrictremotesam","op":"eq","tipo":"REG_SZ","valor":"O:BAG:BAD:(A;;RC;;;BA)"}]|2.3 Opções de segurança|2.3 Security options|Só administrador consulta contas (SAM) pela rede|Only administrators query accounts (SAM) over the network|Ferramentas que listam grupos locais pela rede precisam ser administradoras.|Tools that list local groups over the network need to be administrators.|Consultar contas e grupos de longe mostra ao atacante quem é administrador de cada máquina. Só administrador precisa disso.|Querying accounts and groups remotely shows an attacker who is administrator of each machine. Only administrators need that.||
2.3.10.11:w11 2.3.10.12:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters","nome":"NullSessionShares","op":"sublista","tipo":"REG_MULTI_SZ","valor":[]}]|2.3 Opções de segurança|2.3 Security options|Nenhum compartilhamento aberto a anônimos|No share open to anonymous users|||Um compartilhamento nesta lista abre para qualquer pessoa na rede, sem conta. A lista deve ficar vazia.|A share on this list opens to anyone on the network, with no account. The list should be empty.||
2.3.10.12:w11 2.3.10.13:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"ForceGuest","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Cada conta local entra como ela mesma|Each local account signs in as itself|||Cada pessoa deve entrar com a própria conta. No modo Convidado, todos viram um só e o log não diz quem foi.|Each person should sign in with their own account. In Guest mode everyone becomes the same one and the log does not say who it was.||
2.3.11.1|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"UseMachineId","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Identificar a máquina nas conexões NTLM do sistema|Identify the machine in system NTLM connections|||Serviços do sistema passam a se identificar como a máquina, e não como anônimos, quando usam NTLM.|System services now identify themselves as the machine, not as anonymous, when they use NTLM.||
2.3.11.2|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0","nome":"AllowNullSessionFallback","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Não recorrer a sessão NTLM sem identidade|Do not fall back to NTLM sessions without identity|||Uma sessão sem identidade não tem chave própria para proteger a conversa. É melhor falhar do que cair nela.|A session without identity has no key of its own to protect the conversation. It is better to fail than to fall back to it.||
2.3.11.3|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa\\pku2u","nome":"AllowOnlineID","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Recusar identidade online por PKU2U|Refuse online identities over PKU2U|||Evita que contas de fora da empresa autentiquem na máquina por um caminho que o domínio não controla.|Prevents accounts from outside the company from authenticating to the machine through a path the domain does not control.||
2.3.11.4:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters","nome":"SupportedEncryptionTypes","op":"eq","tipo":"REG_DWORD","valor":2147483640}]|2.3 Opções de segurança|2.3 Security options|Usar só cifra AES no Kerberos|Use only AES encryption in Kerberos|Desliga RC4 no Kerberos: contas de serviço, keytabs e relações de confiança sem AES param de autenticar.|Turns off RC4 in Kerberos: service accounts, keytabs and trusts without AES stop authenticating.|DES e RC4 já foram quebrados. Com AES, um tíquete Kerberos capturado não vira senha com facilidade.|DES and RC4 have already been broken. With AES, a captured Kerberos ticket is not easily turned into a password.||
2.3.11.4:w11,ms2022,ms2019,ms2016,ms2012|alto|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters","nome":"SupportedEncryptionTypes","op":"eq","tipo":"REG_DWORD","valor":2147483640}]|2.3 Opções de segurança|2.3 Security options|Usar só cifra AES no Kerberos|Use only AES encryption in Kerberos|Desliga RC4 no Kerberos: serviços sem chave AES param de autenticar.|Turns off RC4 in Kerberos: services without an AES key stop authenticating.|DES e RC4 já foram quebrados. Com AES, um tíquete Kerberos capturado não vira senha com facilidade.|DES and RC4 have already been broken. With AES, a captured Kerberos ticket is not easily turned into a password.||
2.3.11.5:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"NoLMHash","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Não guardar o hash LM da senha|Do not store the LM hash of passwords|||O hash LM divide a senha em dois pedaços fracos e se quebra em minutos.|The LM hash splits the password into two weak halves and is cracked in minutes.||
2.3.11.5:w11 2.3.11.6:ms2022,ms2019,ms2016,ms2012|medio|sistema||[{"chave":"ForceLogoffWhenHourExpire","op":"eq","valor":1}]|2.3 Opções de segurança|2.3 Security options|Encerrar a sessão ao fim do horário de logon|End the session when logon hours expire|Derruba sessões SMB de quem tem horário de logon restrito.|Drops the SMB sessions of whoever has restricted logon hours.|Faz valer o horário de logon da conta também para quem já estava conectado.|Enforces the account's logon hours on those already connected too.||
2.3.11.6:dc2019|medio|sistema|dominio|[{"chave":"ForceLogoffWhenHourExpire","op":"eq","valor":1}]|2.3 Opções de segurança|2.3 Security options|Encerrar a sessão ao fim do horário de logon|End the session when logon hours expire|Derruba sessões SMB de quem tem horário de logon restrito.|Drops the SMB sessions of whoever has restricted logon hours.|Faz valer o horário de logon da conta também para quem já estava conectado.|Enforces the account's logon hours on those already connected too.||
2.3.11.6:w11 2.3.11.7:ms2022,ms2019,ms2016,ms2012|alto|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"LmCompatibilityLevel","op":"eq","tipo":"REG_DWORD","valor":5}]|2.3 Opções de segurança|2.3 Security options|Aceitar só NTLMv2|Accept NTLMv2 only|Equipamento que só fala NTLMv1 fica inacessível.|Equipment that only speaks NTLMv1 becomes unreachable.|LM e NTLMv1 são quebrados em pouco tempo por quem escuta a rede. Só o NTLMv2 é aceito.|LM and NTLMv1 are quickly broken by whoever listens to the network. Only NTLMv2 is accepted.||
2.3.11.7:dc2019|critico|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa","nome":"LmCompatibilityLevel","op":"eq","tipo":"REG_DWORD","valor":5}]|2.3 Opções de segurança|2.3 Security options|Aceitar só NTLMv2|Accept NTLMv2 only|Equipamento que só fala NTLMv1 para de autenticar no domínio.|Equipment that only speaks NTLMv1 stops authenticating in the domain.|LM e NTLMv1 são quebrados em pouco tempo por quem escuta a rede. Só o NTLMv2 é aceito.|LM and NTLMv1 are quickly broken by whoever listens to the network. Only NTLMv2 is accepted.||
2.3.11.7:w11|medio|registro||[{"aceitos":[1,2],"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LDAP","nome":"ldapclientconfidentiality","op":"em","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Negociar cifra nas consultas LDAP|Negotiate encryption in LDAP queries|Servidor LDAP que não cifra deixa de responder.|LDAP servers that do not encrypt stop answering.|O que se consulta no diretório passa cifrado, sem expor contas e grupos a quem escuta a rede.|What is queried in the directory travels encrypted, without exposing accounts and groups to whoever listens to the network.||
2.3.11.8|medio|registro||[{"aceitos":[1,2],"chave":"HKLM\\System\\CurrentControlSet\\Services\\LDAP","nome":"LDAPClientIntegrity","op":"em","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Negociar assinatura nas consultas LDAP|Negotiate signing in LDAP queries|Servidor LDAP que não assina deixa de responder.|LDAP servers that do not sign stop answering.|Sem assinatura, alguém no caminho pode trocar a resposta do diretório ou alterar o pedido.|Without signing, someone on the way can swap the directory's answer or alter the request.||
2.3.11.9|medio|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0","nome":"NTLMMinClientSec","op":"eq","tipo":"REG_DWORD","valor":537395200}]|2.3 Opções de segurança|2.3 Security options|Exigir sessão NTLM forte como cliente|Require strong NTLM sessions as a client|Aparelho antigo sem NTLMv2 e 128 bits para de conectar.|Old devices without NTLMv2 and 128 bits stop connecting.|Pede proteção forte nas sessões NTLM que a máquina abre. Sem isso, dá para rebaixar a conversa a uma versão fraca.|Asks for strong protection in the NTLM sessions the machine opens. Without it, the conversation can be downgraded to a weak version.||
2.3.11.10|medio|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Lsa\\MSV1_0","nome":"NTLMMinServerSec","op":"eq","tipo":"REG_DWORD","valor":537395200}]|2.3 Opções de segurança|2.3 Security options|Exigir sessão NTLM forte como servidor|Require strong NTLM sessions as a server|Aparelho antigo sem NTLMv2 e 128 bits para de conectar.|Old devices without NTLMv2 and 128 bits stop connecting.|O mesmo do lado que recebe: a sessão NTLM só é aceita com proteção de 128 bits.|The same on the receiving side: the NTLM session is only accepted with 128-bit protection.||
2.3.11.11:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0","nome":"AuditReceivingNTLMTraffic","op":"eq","tipo":"REG_DWORD","valor":2}]|2.3 Opções de segurança|2.3 Security options|Registrar o NTLM que chega|Log incoming NTLM|||Mostra quem ainda usa NTLM para entrar nesta máquina. Sem essa lista não há como desligá-lo com segurança.|Shows who still uses NTLM to reach this machine. Without that list there is no safe way to turn it off.||
2.3.11.12:dc2019|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters","nome":"AuditNTLMInDomain","op":"eq","tipo":"REG_DWORD","valor":7}]|2.3 Opções de segurança|2.3 Security options|Controlador: registrar o NTLM do domínio|Controller: log NTLM in the domain|||Reúne no controlador quem ainda usa NTLM no domínio inteiro, passo necessário para desligá-lo.|Gathers on the controller who still uses NTLM across the domain, a necessary step before turning it off.||
2.3.11.12:w11 2.3.11.13:dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"aceitos":[1,2],"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0","nome":"RestrictSendingNTLMTraffic","op":"em","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Registrar o NTLM que sai|Log outgoing NTLM|||Registra para quais servidores a máquina ainda manda NTLM, que pode ser capturado e reaproveitado.|Records which servers the machine still sends NTLM to, since it can be captured and reused.||
2.3.13.1:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"ShutdownWithoutLogon","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|Não desligar a máquina sem fazer logon|Do not shut the machine down without signing in|||Num servidor, quem chega à tela não deve poder desligá-lo sem dizer quem é.|On a server, whoever reaches the screen should not be able to shut it down without saying who they are.||
2.3.15.1|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Session Manager\\Kernel","nome":"ObCaseInsensitive","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Ignorar maiúsculas em subsistemas que não são Windows|Ignore case in non-Windows subsystems|||Dois objetos com o mesmo nome, um em maiúscula e outro em minúscula, podem esconder um arquivo falso ao lado do verdadeiro.|Two objects with the same name, one in upper case and one in lower case, can hide a fake file next to the real one.||
2.3.15.2|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Control\\Session Manager","nome":"ProtectionMode","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|Proteger os objetos internos do sistema|Protect internal system objects|||Usuário comum pode ler objetos internos do sistema criados por outros, mas não mudar.|Standard users can read internal system objects created by others, but not change them.||
2.3.17.1|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"FilterAdministratorToken","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: valer também para o Administrador original|UAC: apply to the built-in Administrator too|||A conta Administrador original roda tudo com poder total e sem perguntar. Aqui ela passa pelo mesmo aviso das outras.|The built-in Administrator account runs everything with full power and without asking. Here it goes through the same prompt as the others.||
2.3.17.2|medio|registro||[{"aceitos":[1,2],"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"ConsentPromptBehaviorAdmin","op":"em","tipo":"REG_DWORD","valor":2}]|2.3 Opções de segurança|2.3 Security options|UAC: pedir confirmação ao administrador em tela isolada|UAC: ask administrators to confirm on an isolated screen|Administradores passam a confirmar cada elevação na área segura.|Administrators now confirm each elevation on the secure desktop.|O pedido de confirmação em tela isolada impede que um programa se dê privilégio de administrador sem ninguém ver.|Asking for confirmation on an isolated screen prevents a program from giving itself administrator privileges unseen.||
2.3.17.3|alto|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"ConsentPromptBehaviorUser","op":"eq","tipo":"REG_DWORD","valor":0}]|2.3 Opções de segurança|2.3 Security options|UAC: negar elevação ao usuário comum|UAC: deny elevation to standard users|Usuário comum não vê mais o pedido de senha de administrador; o suporte precisa entrar com outra conta.|Standard users no longer see the administrator password prompt; support has to sign in with another account.|O usuário comum recebe uma negativa, em vez de um campo de senha onde alguém acabaria digitando a de um administrador.|Standard users get a refusal instead of a password field where someone would end up typing an administrator's.||
2.3.17.4|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableInstallerDetection","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: detectar instaladores|UAC: detect installers|||Instaladores passam a pedir confirmação, em vez de agirem sem aviso.|Installers now ask for confirmation instead of acting silently.||
2.3.17.5|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableSecureUIAPaths","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: elevar app de acessibilidade só de pasta protegida|UAC: elevate accessibility apps only from protected folders|||Programas que controlam a tela só ganham privilégio se estiverem em pastas protegidas, onde usuário comum não grava.|Programs that control the screen only gain privileges if they are in protected folders, where standard users cannot write.||
2.3.17.6|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableLUA","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: ligado para todos os administradores|UAC: on for every administrator|||É a chave geral do UAC. Desligada, tudo o que um administrador abre já roda com poder total.|This is the master switch of UAC. When off, everything an administrator opens already runs with full power.||
2.3.17.7|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"PromptOnSecureDesktop","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: mostrar o pedido em tela isolada|UAC: show the prompt on an isolated screen|||Na tela isolada, outro programa não consegue imitar nem clicar no aviso do UAC.|On the isolated screen, no other program can imitate or click the UAC prompt.||
2.3.17.8|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableVirtualization","op":"eq","tipo":"REG_DWORD","valor":1}]|2.3 Opções de segurança|2.3 Security options|UAC: desviar gravação de programa antigo|UAC: redirect writes from old programs|||Programa antigo que tenta gravar em pasta do sistema é levado para uma cópia do usuário, sem precisar rodar como administrador.|An old program that tries to write to a system folder is taken to a copy of the user's, without having to run as administrator.||
5.1:dc2019|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Spooler","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Controlador: desligar o spooler de impressão|Controller: turn off the print spooler|O controlador deixa de servir impressoras.|The controller stops serving printers.|Um controlador não imprime. Com o spooler ligado, dá para forçá-lo a se autenticar em outra máquina e roubar essa identidade.|A controller does not print. With the spooler on, it can be forced to authenticate to another machine and have that identity stolen.||
5.3:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Browser","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o serviço Computer Browser|Turn off the Computer Browser service|||Serviço antigo que lista máquinas da rede e depende do SMB 1, já abandonado.|An old service that lists machines on the network and depends on SMB 1, now abandoned.||
5.7:w11|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\IISADMIN","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar a administração do IIS|Turn off IIS administration|Sites hospedados na máquina param.|Sites hosted on the machine stop.|Uma estação não precisa administrar servidor web. Serviço parado não tem falha para explorar.|A workstation does not need to administer a web server. A stopped service has no flaw to exploit.||
5.8:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\irmon","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o serviço de infravermelho|Turn off the infrared service|||Receber arquivo por infravermelho não tem uso hoje e abre uma entrada para quem está por perto.|Receiving files over infrared has no use today and opens a way in for whoever is nearby.||
5.10:w11|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\FTPSVC","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o servidor FTP da Microsoft|Turn off the Microsoft FTP server|Sites FTP hospedados na máquina param.|FTP sites hosted on the machine stop.|O FTP manda senha e arquivo abertos pela rede. Uma estação não deve oferecer isso.|FTP sends passwords and files in the clear over the network. A workstation should not offer that.||
5.12:w11|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\sshd","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o servidor OpenSSH|Turn off the OpenSSH server|O acesso SSH à máquina para.|SSH access to the machine stops.|O acesso remoto por SSH numa estação passa ao largo do controle feito para a Área de Trabalho Remota.|Remote access over SSH on a workstation bypasses the controls made for Remote Desktop.||
5.23:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\RpcLocator","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o localizador de RPC|Turn off the RPC locator|||Só existe por compatibilidade com programas muito antigos. Ligado, é mais um serviço exposto sem motivo.|It only exists for compatibility with very old programs. When on, it is one more service exposed for no reason.||
5.25:w11|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\RemoteAccess","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o roteamento e acesso remoto|Turn off routing and remote access|Desliga um serviço do Windows; confirme se ninguém depende dele.|Turns off a Windows service; confirm that no one depends on it.|Uma estação que encaminha tráfego vira ponte entre redes que deveriam estar separadas.|A workstation that forwards traffic becomes a bridge between networks that should be separate.||
5.27:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\simptcp","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar os serviços TCP/IP simples|Turn off the simple TCP/IP services|||Eco, gerador de caracteres e afins são serviços de teste que servem para amplificar ataques.|Echo, character generator and the like are test services that help amplify attacks.||
5.29:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\sacsvr","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o console de emergência (SAC)|Turn off the emergency console (SAC)|||É um console de emergência por porta serial, feito para servidor. Numa estação só abre mais um acesso.|It is an emergency console over a serial port, made for servers. On a workstation it only opens one more way in.||
5.30:w11|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\SSDPSRV","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar a descoberta SSDP|Turn off SSDP discovery|Desliga um serviço do Windows; confirme se ninguém depende dele. Descoberta de aparelhos UPnP para.|Turns off a Windows service; confirm that no one depends on it. UPnP device discovery stops.|Anuncia e procura aparelhos na rede. Mostra a máquina a quem estiver ouvindo e já teve falhas graves.|Announces and looks for devices on the network. It shows the machine to whoever is listening and has had serious flaws.||
5.31:w11|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\upnphost","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o host de aparelhos UPnP|Turn off the UPnP device host|Desliga um serviço do Windows; confirme se ninguém depende dele. Descoberta de aparelhos UPnP para.|Turns off a Windows service; confirm that no one depends on it. UPnP device discovery stops.|Aparelhos UPnP se configuram sem autenticação. Numa rede de empresa isso não deve acontecer.|UPnP devices configure themselves without authentication. On a company network that should not happen.||
5.32:w11|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\WMSvc","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o gerenciamento web do IIS|Turn off IIS web management|Desliga um serviço do Windows; confirme se ninguém depende dele.|Turns off a Windows service; confirm that no one depends on it.|Permite administrar o IIS de longe. Sem servidor web na estação, é uma porta aberta à toa.|Allows administering IIS remotely. With no web server on the workstation, it is a door open for nothing.||
5.35:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\WMPNetworkSvc","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o compartilhamento do Windows Media Player|Turn off Windows Media Player sharing|||Compartilha músicas e vídeos com a rede toda, algo que não cabe numa máquina de trabalho.|Shares music and videos with the whole network, something that does not belong on a work machine.||
5.36:w11|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\icssvc","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o hotspot móvel|Turn off the mobile hotspot|O notebook deixa de compartilhar internet (ponto de acesso móvel).|The laptop stops sharing its internet connection (mobile hotspot).|Dividir a conexão pelo celular ou Wi-Fi cria uma rede paralela, sem os controles da empresa.|Sharing the connection over mobile or Wi-Fi creates a parallel network, without the company's controls.||
5.40:w11|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\W3SVC","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o servidor web do IIS|Turn off the IIS web server|Sites hospedados na máquina param.|Sites hosted on the machine stop.|Um servidor web esquecido numa estação costuma ficar desatualizado e exposto.|A web server forgotten on a workstation usually ends up outdated and exposed.||
5.41:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\XboxGipSvc","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o serviço de acessórios Xbox|Turn off the Xbox accessory service|||Serve a acessórios de videogame. Fora disso, é código rodando sem necessidade.|Serves video game accessories. Other than that, it is code running without need.||
5.42:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\XblAuthManager","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar a autenticação do Xbox Live|Turn off Xbox Live authentication|||Autentica em contas Xbox. Uma máquina de trabalho não usa.|Authenticates Xbox accounts. A work machine does not use it.||
5.43:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\XblGameSave","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar o salvamento de jogos do Xbox Live|Turn off Xbox Live game saves|||Envia jogos salvos para a nuvem. Sem uso no trabalho, é só mais tráfego e mais superfície.|Sends saved games to the cloud. With no use at work, it is just more traffic and more surface.||
5.44:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\XboxNetApiSvc","nome":"Start","op":"eq","seExiste":true,"tipo":"REG_DWORD","valor":4}]|5 Serviços|5 Services|Desligar a rede do Xbox Live|Turn off the Xbox Live network|||Dá suporte a jogos em rede. Sem jogos, não precisa estar ligado.|Supports online games. Without games, it does not need to be on.||
9.1.1:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: ligado|Domain firewall: on|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Mesmo na rede da empresa, uma máquina infectada tenta alcançar as vizinhas. O firewall ligado é o que a segura.|Even on the company network, an infected machine tries to reach its neighbors. An active firewall is what holds it back.||
9.1.1:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: ligado|Domain firewall: on|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Mesmo na rede da empresa, uma máquina infectada tenta alcançar as vizinhas. O firewall ligado é o que a segura.|Even on the company network, an infected machine tries to reach its neighbors. An active firewall is what holds it back.||
9.1.1:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: ligado|Domain firewall: on|Conexões de entrada sem regra param: agentes, suporte remoto e compartilhamentos.|Inbound connections without a rule stop: agents, remote support and shares.|Mesmo na rede da empresa, uma máquina infectada tenta alcançar as vizinhas. O firewall ligado é o que a segura.|Even on the company network, an infected machine tries to reach its neighbors. An active firewall is what holds it back.||
9.1.2:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: bloquear entrada sem regra|Domain firewall: block inbound traffic without a rule|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Só entra o que tem regra. Um serviço novo não fica exposto por acidente.|Only what has a rule gets in. A new service is not exposed by accident.||
9.1.2:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: bloquear entrada sem regra|Domain firewall: block inbound traffic without a rule|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Só entra o que tem regra. Um serviço novo não fica exposto por acidente.|Only what has a rule gets in. A new service is not exposed by accident.||
9.1.2:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: bloquear entrada sem regra|Domain firewall: block inbound traffic without a rule|Bloqueia toda entrada sem regra explícita.|Blocks all inbound traffic without an explicit rule.|Só entra o que tem regra. Um serviço novo não fica exposto por acidente.|Only what has a rule gets in. A new service is not exposed by accident.||
9.1.3:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"DefaultOutboundAction","op":"eq","tipo":"REG_DWORD","valor":0}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: deixar a saída liberada|Domain firewall: leave outbound traffic open|||Bloquear toda saída sem mapear antes para serviços. O padrão libera, e as regras de bloqueio entram uma a uma.|Blocking all outbound traffic without mapping it first stops services. The default allows it, and block rules come in one by one.||
9.1.3:w11,dc2019,ms2022,ms2019,ms2016 9.1.4:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile","nome":"DisableNotifications","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: não avisar o usuário|Domain firewall: do not notify the user|||O usuário não decide sobre o firewall; o aviso só confunde e gera pedido de liberação sem critério.|Users do not decide about the firewall; the notice only confuses and leads to careless requests to open ports.||
9.1.4:w11,dc2019,ms2022,ms2019,ms2016 9.1.5:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging","nome":"LogFilePath","op":"existe","tipo":"REG_SZ","valor":"%SystemRoot%\\System32\\logfiles\\firewall\\domainfw.log"}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: arquivo de log próprio|Domain firewall: separate log file|||Um arquivo de log por perfil facilita achar o que aconteceu em cada tipo de rede.|One log file per profile makes it easier to find what happened on each type of network.||
9.1.5:w11,dc2019,ms2022,ms2019,ms2016 9.1.6:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging","limite":16384,"nome":"LogFileSize","op":"min","tipo":"REG_DWORD","valor":16384}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: log de 16 MB ou mais|Domain firewall: log of 16 MB or more|||Com log pequeno, os registros de um ataque são cobertos pelos novos em pouco tempo.|With a small log, the records of an attack are soon overwritten by new ones.||
9.1.6:w11,dc2019,ms2022,ms2019,ms2016 9.1.7:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging","nome":"LogDroppedPackets","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: registrar o que foi barrado|Domain firewall: log what was blocked|||O que foi barrado mostra varredura na rede e também ajuda a achar por que um programa não conecta.|What was blocked shows network scans and also helps find out why a program does not connect.||
9.1.7:w11,dc2019,ms2022,ms2019,ms2016 9.1.8:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging","nome":"LogSuccessfulConnections","op":"eq","tipo":"REG_DWORD","valor":1}]|9.1 Firewall no domínio|9.1 Firewall on the domain network|Firewall no domínio: registrar o que foi aceito|Domain firewall: log what was allowed|||Saber quem se conectou com sucesso permite refazer o caminho de um invasor.|Knowing who connected successfully makes it possible to retrace an intruder's path.||
9.2.1:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: ligado|Private network firewall: on|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Na rede de casa ou de um parceiro, a máquina fica ao lado de aparelhos que a empresa não controla.|On a home or partner network, the machine sits next to devices the company does not control.||
9.2.1:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: ligado|Private network firewall: on|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Na rede de casa ou de um parceiro, a máquina fica ao lado de aparelhos que a empresa não controla.|On a home or partner network, the machine sits next to devices the company does not control.||
9.2.1:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: ligado|Private network firewall: on|Conexões de entrada sem regra param: agentes, suporte remoto e compartilhamentos.|Inbound connections without a rule stop: agents, remote support and shares.|Na rede de casa ou de um parceiro, a máquina fica ao lado de aparelhos que a empresa não controla.|On a home or partner network, the machine sits next to devices the company does not control.||
9.2.2:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: bloquear entrada sem regra|Private network firewall: block inbound traffic without a rule|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Em rede de terceiros, nada deve entrar sem uma regra que diga por quê.|On someone else's network, nothing should get in without a rule that says why.||
9.2.2:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: bloquear entrada sem regra|Private network firewall: block inbound traffic without a rule|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Em rede de terceiros, nada deve entrar sem uma regra que diga por quê.|On someone else's network, nothing should get in without a rule that says why.||
9.2.2:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: bloquear entrada sem regra|Private network firewall: block inbound traffic without a rule|Bloqueia toda entrada sem regra explícita.|Blocks all inbound traffic without an explicit rule.|Em rede de terceiros, nada deve entrar sem uma regra que diga por quê.|On someone else's network, nothing should get in without a rule that says why.||
9.2.3:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"DefaultOutboundAction","op":"eq","tipo":"REG_DWORD","valor":0}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: deixar a saída liberada|Private network firewall: leave outbound traffic open|||Fixar o padrão evita que alguém bloqueie toda a saída sem querer e deixe o servidor isolado.|Fixing the default prevents someone from blocking all outbound traffic by accident and isolating the server.||
9.2.3:w11,dc2019,ms2022,ms2019,ms2016 9.2.4:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile","nome":"DisableNotifications","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: não avisar o usuário|Private network firewall: do not notify the user|||Fora da empresa, a pessoa tenderia a clicar em Permitir só para tirar o aviso da frente.|Outside the company, people would tend to click Allow just to get the notice out of the way.||
9.2.4:w11,dc2019,ms2022,ms2019,ms2016 9.2.5:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging","nome":"LogFilePath","op":"existe","tipo":"REG_SZ","valor":"%SystemRoot%\\System32\\logfiles\\firewall\\privatefw.log"}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: arquivo de log próprio|Private network firewall: separate log file|||Separa o registro da rede particular do da empresa, para não misturar as duas histórias.|Separates the private network record from the company's, so the two stories do not mix.||
9.2.5:w11,dc2019,ms2022,ms2019,ms2016 9.2.6:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging","limite":16384,"nome":"LogFileSize","op":"min","tipo":"REG_DWORD","valor":16384}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: log de 16 MB ou mais|Private network firewall: log of 16 MB or more|||Guarda dias suficientes para olhar depois o que ocorreu fora da empresa.|Keeps enough days to look back at what happened outside the company.||
9.2.6:w11,dc2019,ms2022,ms2019,ms2016 9.2.7:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging","nome":"LogDroppedPackets","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: registrar o que foi barrado|Private network firewall: log what was blocked|||Mostra se alguém na rede de fora tentou alcançar a máquina.|Shows whether anyone on the outside network tried to reach the machine.||
9.2.7:w11,dc2019,ms2022,ms2019,ms2016 9.2.8:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging","nome":"LogSuccessfulConnections","op":"eq","tipo":"REG_DWORD","valor":1}]|9.2 Firewall em rede particular|9.2 Firewall on private networks|Firewall em rede particular: registrar o que foi aceito|Private network firewall: log what was allowed|||Registra as conexões aceitas fora da empresa, onde não há outro equipamento de olho.|Records the connections accepted outside the company, where no other equipment is watching.||
9.3.1:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ligado|Public network firewall: on|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Em hotel, café ou aeroporto, o firewall da própria máquina é a única barreira.|In a hotel, café or airport, the machine's own firewall is the only barrier.||
9.3.1:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ligado|Public network firewall: on|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Em hotel, café ou aeroporto, o firewall da própria máquina é a única barreira.|In a hotel, café or airport, the machine's own firewall is the only barrier.||
9.3.1:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"EnableFirewall","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ligado|Public network firewall: on|Conexões de entrada sem regra param: agentes, suporte remoto e compartilhamentos.|Inbound connections without a rule stop: agents, remote support and shares.|Em hotel, café ou aeroporto, o firewall da própria máquina é a única barreira.|In a hotel, café or airport, the machine's own firewall is the only barrier.||
9.3.2:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: bloquear entrada sem regra|Public network firewall: block inbound traffic without a rule|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Em rede pública, qualquer conexão que chega sem ser chamada é suspeita.|On a public network, any uninvited incoming connection is suspicious.||
9.3.2:ms2022,ms2019,ms2016,ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: bloquear entrada sem regra|Public network firewall: block inbound traffic without a rule|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule.|Em rede pública, qualquer conexão que chega sem ser chamada é suspeita.|On a public network, any uninvited incoming connection is suspicious.||
9.3.2:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"DefaultInboundAction","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: bloquear entrada sem regra|Public network firewall: block inbound traffic without a rule|Bloqueia toda entrada sem regra explícita.|Blocks all inbound traffic without an explicit rule.|Em rede pública, qualquer conexão que chega sem ser chamada é suspeita.|On a public network, any uninvited incoming connection is suspicious.||
9.3.3:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"DefaultOutboundAction","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: deixar a saída liberada|Public network firewall: leave outbound traffic open|||O cuidado em rede pública é com o que entra. Cortar a saída derrubaria até a atualização do Windows.|On a public network the concern is with what comes in. Cutting outbound traffic would break even Windows Update.||
9.3.3:w11,dc2019,ms2022,ms2019,ms2016 9.3.4:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"DisableNotifications","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: não avisar o usuário|Public network firewall: do not notify the user|||Em rede pública a resposta certa é sempre não. Melhor nem perguntar.|On a public network the right answer is always no. Better not even to ask.||
9.3.4:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"AllowLocalPolicyMerge","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ignorar regras locais|Public network firewall: ignore local rules|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada. As regras criadas localmente deixam de valer.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule. Locally created rules stop working.|Uma regra criada na própria máquina, por pessoa ou programa, não pode abrir porta em rede pública.|A rule created on the machine itself, by a person or a program, cannot open a port on a public network.||
9.3.4:ms2022,ms2019,ms2016 9.3.5:ms2012|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"AllowLocalPolicyMerge","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ignorar regras locais|Public network firewall: ignore local rules|Ligar o firewall no servidor corta aplicação, agente e monitoramento sem regra de entrada. As regras criadas localmente deixam de valer.|Turning on the firewall on the server cuts applications, agents and monitoring without an inbound rule. Locally created rules stop working.|Uma regra criada na própria máquina, por pessoa ou programa, não pode abrir porta em rede pública.|A rule created on the machine itself, by a person or a program, cannot open a port on a public network.||
9.3.4:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"AllowLocalPolicyMerge","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ignorar regras locais|Public network firewall: ignore local rules|Regras criadas localmente por aplicativos deixam de valer na rede pública.|Rules created locally by applications stop working on the public network.|Uma regra criada na própria máquina, por pessoa ou programa, não pode abrir porta em rede pública.|A rule created on the machine itself, by a person or a program, cannot open a port on a public network.||
9.3.5:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"AllowLocalIPsecPolicyMerge","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ignorar regras locais de IPsec|Public network firewall: ignore local IPsec rules|Se o firewall está desligado, ligar no controlador de domínio pode cortar replicação, agentes e aplicações sem regra de entrada.|If the firewall is off, turning it on at the domain controller may cut replication, agents and applications without an inbound rule.|Regras locais de conexão segura também ficam de fora, para valer só o que a empresa definiu.|Local connection security rules are left out too, so only what the company defined applies.||
9.3.5:w11,ms2022,ms2019,ms2016 9.3.6:ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile","nome":"AllowLocalIPsecPolicyMerge","op":"eq","tipo":"REG_DWORD","valor":0}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: ignorar regras locais de IPsec|Public network firewall: ignore local IPsec rules|Regras IPsec locais deixam de valer na rede pública.|Local IPsec rules stop working on the public network.|Regras locais de conexão segura também ficam de fora, para valer só o que a empresa definiu.|Local connection security rules are left out too, so only what the company defined applies.||
9.3.6:w11,dc2019,ms2022,ms2019,ms2016 9.3.7:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging","nome":"LogFilePath","op":"existe","tipo":"REG_SZ","valor":"%SystemRoot%\\System32\\logfiles\\firewall\\publicfw.log"}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: arquivo de log próprio|Public network firewall: separate log file|||O registro da rede pública é o mais útil numa investigação e merece um arquivo só dele.|The public network record is the most useful in an investigation and deserves its own file.||
9.3.7:w11,dc2019,ms2022,ms2019,ms2016 9.3.8:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging","limite":16384,"nome":"LogFileSize","op":"min","tipo":"REG_DWORD","valor":16384}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: log de 16 MB ou mais|Public network firewall: log of 16 MB or more|||Rede pública gera muito registro. Com mais espaço, o que interessa não se perde.|Public networks generate many records. With more space, what matters is not lost.||
9.3.8:w11,dc2019,ms2022,ms2019,ms2016 9.3.9:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging","nome":"LogDroppedPackets","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: registrar o que foi barrado|Public network firewall: log what was blocked|||Deixa ver as tentativas de acesso feitas por estranhos na mesma rede.|Shows access attempts made by strangers on the same network.||
9.3.9:w11,dc2019,ms2022,ms2019,ms2016 9.3.10:ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging","nome":"LogSuccessfulConnections","op":"eq","tipo":"REG_DWORD","valor":1}]|9.3 Firewall em rede pública|9.3 Firewall on public networks|Firewall em rede pública: registrar o que foi aceito|Public network firewall: log what was allowed|||Se algo entrou por uma rede pública, este registro é por onde se começa a procurar.|If something came in through a public network, this record is where the search begins.||
17.1.1|baixo|auditoria||[{"guid":"{0CCE923F-69AE-11D9-BED3-505054503030}","nome":"Credential Validation","valor":3}]|17.1 Auditoria: conferência de senha|17.1 Audit: password validation|Auditar conferência de senhas|Audit password validation|||Mostra senha testada contra as contas, certa ou errada. É onde aparece quem tenta adivinhar.|Shows passwords tried against accounts, right or wrong. This is where password guessing shows up.||
17.1.2:dc2019|baixo|auditoria||[{"guid":"{0CCE9242-69AE-11D9-BED3-505054503030}","nome":"Kerberos Authentication Service","valor":3}]|17.1 Auditoria: conferência de senha|17.1 Audit: password validation|Auditar pedidos de tíquete Kerberos|Audit Kerberos ticket requests|||Mostra os pedidos de tíquete inicial, onde aparece quem testa senhas contra o domínio.|Shows the initial ticket requests, where whoever is testing passwords against the domain shows up.||
17.1.3:dc2019|baixo|auditoria||[{"guid":"{0CCE9240-69AE-11D9-BED3-505054503030}","nome":"Kerberos Service Ticket Operations","valor":3}]|17.1 Auditoria: conferência de senha|17.1 Audit: password validation|Auditar tíquetes de serviço do Kerberos|Audit Kerberos service tickets|||Muitos pedidos de tíquete de serviço de uma só conta sugerem alguém juntando material para quebrar senhas.|Many service ticket requests from a single account suggest someone gathering material to crack passwords.||
17.2.1|baixo|auditoria||[{"guid":"{0CCE9239-69AE-11D9-BED3-505054503030}","nome":"Application Group Management","valor":3}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar grupos de aplicação|Audit application groups|||Grupos de aplicação também dão acesso. Mudança neles precisa deixar rastro.|Application groups grant access too. Changes to them need to leave a trail.||
17.2.2:dc2019|baixo|auditoria||[{"guid":"{0CCE9236-69AE-11D9-BED3-505054503030}","nome":"Computer Account Management","valor":1}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar mudanças em contas de computador|Audit computer account changes|||Computador criado ou alterado no domínio pode ser uma máquina falsa em preparação.|A computer created or changed in the domain may be a fake machine being prepared.||
17.2.2:w11 17.2.5:dc2019,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9237-69AE-11D9-BED3-505054503030}","nome":"Security Group Management","valor":1}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar mudanças em grupos de segurança|Audit security group changes|||Entrar num grupo de administradores é um passo comum de um ataque. Este registro diz quem pôs quem.|Joining an administrators group is a common step in an attack. This record says who added whom.||
17.2.3:dc2019|baixo|auditoria||[{"guid":"{0CCE9238-69AE-11D9-BED3-505054503030}","nome":"Distribution Group Management","valor":1}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar mudanças em grupos de distribuição|Audit distribution group changes|||Mudança em lista de distribuição pode desviar mensagens internas para outra pessoa.|Changing a distribution list can divert internal messages to someone else.||
17.2.3:w11 17.2.6:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|auditoria||[{"guid":"{0CCE9235-69AE-11D9-BED3-505054503030}","nome":"User Account Management","valor":3}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar mudanças em contas de usuário|Audit user account changes|||Conta criada, reativada ou com senha trocada fora do processo é sinal clássico de invasão.|An account created, reactivated or with its password changed outside the process is a classic sign of intrusion.||
17.2.4:dc2019|baixo|auditoria||[{"guid":"{0CCE923A-69AE-11D9-BED3-505054503030}","nome":"Other Account Management Events","valor":1}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar outros eventos de contas|Audit other account events|||Registra leitura de hash de senha e consulta à política de senhas, comuns na fase de preparo de um ataque.|Records password hash reads and password policy queries, common while an attack is being prepared.||
17.2.5:ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE9237-69AE-11D9-BED3-505054503030}","nome":"Security Group Management","valor":3}]|17.2 Auditoria: contas e grupos|17.2 Audit: accounts and groups|Auditar mudanças em grupos de segurança|Audit security group changes|||Entrar num grupo de administradores é um passo comum de um ataque. Este registro diz quem pôs quem.|Joining an administrators group is a common step in an attack. This record says who added whom.||
17.3.1:ms2012 17.3.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|auditoria||[{"guid":"{0CCE922B-69AE-11D9-BED3-505054503030}","nome":"Process Creation","valor":1}]|17.3 Auditoria: programas e aparelhos|17.3 Audit: programs and devices|Auditar programas abertos|Audit started programs|||Saber qual programa abriu, quando e por quem é a base de quase toda investigação.|Knowing which program started, when and by whom is the basis of almost every investigation.||
17.3.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|auditoria||[{"guid":"{0CCE9248-69AE-11D9-BED3-505054503030}","nome":"PNP Activity","valor":1}]|17.3 Auditoria: programas e aparelhos|17.3 Audit: programs and devices|Auditar aparelhos conectados|Audit connected devices|||Registra cada aparelho conectado, o que ajuda a rastrear pen drive e adaptador estranho.|Records each connected device, which helps trace USB sticks and unknown adapters.||
17.4.1:dc2019|baixo|auditoria||[{"guid":"{0CCE923B-69AE-11D9-BED3-505054503030}","nome":"Directory Service Access","valor":3}]|17.4 Auditoria: diretório|17.4 Audit: directory|Auditar acesso ao diretório|Audit directory access|||Mostra quem tentou alcançar objetos protegidos do diretório.|Shows who tried to reach protected directory objects.||
17.4.2:dc2019|baixo|auditoria||[{"guid":"{0CCE923C-69AE-11D9-BED3-505054503030}","nome":"Directory Service Changes","valor":1}]|17.4 Auditoria: diretório|17.4 Audit: directory|Auditar mudanças no diretório|Audit directory changes|||Guarda o valor antigo e o novo de cada mudança no diretório, para dar para desfazer e apurar.|Keeps the old and new value of each directory change, so it can be undone and investigated.||
17.5.1:dc2019,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9217-69AE-11D9-BED3-505054503030}","nome":"Account Lockout","valor":2}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar bloqueio de contas|Audit account lockouts|||Conta bloqueada pode ser esquecimento ou ataque. O registro mostra de onde vieram as tentativas.|A locked account can be forgetfulness or an attack. The record shows where the attempts came from.||
17.5.1:w11,ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE9217-69AE-11D9-BED3-505054503030}","nome":"Account Lockout","valor":3}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar bloqueio de contas|Audit account lockouts|||Conta bloqueada pode ser esquecimento ou ataque. O registro mostra de onde vieram as tentativas.|A locked account can be forgetfulness or an attack. The record shows where the attempts came from.||
17.5.2:ms2012 17.5.3:w11,dc2019,ms2022,ms2019,ms2016|baixo|auditoria||[{"guid":"{0CCE9216-69AE-11D9-BED3-505054503030}","nome":"Logoff","valor":1}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar o fim das sessões|Audit the end of sessions|||O fim da sessão, junto com o começo, diz por quanto tempo alguém esteve na máquina.|The end of the session, together with its start, tells how long someone was on the machine.||
17.5.2:ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE9249-69AE-11D9-BED3-505054503030}","nome":"Group Membership","valor":3}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar os grupos de quem entra|Audit the groups of whoever signs in|||Guarda os grupos da pessoa no momento do logon, e com isso o poder que ela tinha naquela hora.|Keeps the person's groups at logon time, and with that the power they had at that moment.||
17.5.2:w11,dc2019,ms2019|baixo|auditoria||[{"guid":"{0CCE9249-69AE-11D9-BED3-505054503030}","nome":"Group Membership","valor":1}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar os grupos de quem entra|Audit the groups of whoever signs in|||Guarda os grupos da pessoa no momento do logon, e com isso o poder que ela tinha naquela hora.|Keeps the person's groups at logon time, and with that the power they had at that moment.||
17.5.3:ms2012 17.5.4:w11,dc2019,ms2022,ms2019,ms2016|baixo|auditoria||[{"guid":"{0CCE9215-69AE-11D9-BED3-505054503030}","nome":"Logon","valor":3}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar os logons|Audit logons|||Quem entrou, de onde e como. A falha mostra a tentativa; o sucesso mostra o que funcionou.|Who signed in, from where and how. Failure shows the attempt; success shows what worked.||
17.5.4:ms2012 17.5.5:w11,dc2019,ms2022,ms2019,ms2016|baixo|auditoria||[{"guid":"{0CCE921C-69AE-11D9-BED3-505054503030}","nome":"Other LogonLogoff Events","valor":3}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar reconexões e bloqueios de tela|Audit reconnections and screen locks|||Traz reconexões, bloqueio de tela e tentativas repetidas que o registro comum de logon não mostra.|Brings reconnections, screen locks and repeated attempts that the ordinary logon record does not show.||
17.5.5:ms2012 17.5.6:w11,dc2019,ms2019|baixo|auditoria||[{"guid":"{0CCE921B-69AE-11D9-BED3-505054503030}","nome":"Special Logon","valor":1}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar logon com poder de administrador|Audit logons with administrator power|||Avisa quando entra alguém com poder de administrador, o logon que mais interessa acompanhar.|Tells when someone with administrator power signs in, the logon that matters most to follow.||
17.5.6:ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE921B-69AE-11D9-BED3-505054503030}","nome":"Special Logon","valor":3}]|17.5 Auditoria: logon|17.5 Audit: logon|Auditar logon com poder de administrador|Audit logons with administrator power|||Avisa quando entra alguém com poder de administrador, o logon que mais interessa acompanhar.|Tells when someone with administrator power signs in, the logon that matters most to follow.||
17.6.1:dc2019|medio|auditoria||[{"guid":"{0CCE9244-69AE-11D9-BED3-505054503030}","nome":"Detailed File Share","valor":2}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar arquivos negados em compartilhamentos|Audit files denied in shares|Aumenta bastante o volume do log de segurança no controlador.|Greatly increases the volume of the security log on the controller.|Mostra quem tentou abrir um arquivo compartilhado sem ter permissão.|Shows who tried to open a shared file without permission.||
17.6.1:ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE9244-69AE-11D9-BED3-505054503030}","nome":"Detailed File Share","valor":3}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar arquivos negados em compartilhamentos|Audit files denied in shares|||Mostra quem tentou abrir um arquivo compartilhado sem ter permissão.|Shows who tried to open a shared file without permission.||
17.6.1:w11,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9244-69AE-11D9-BED3-505054503030}","nome":"Detailed File Share","valor":2}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar arquivos negados em compartilhamentos|Audit files denied in shares|||Mostra quem tentou abrir um arquivo compartilhado sem ter permissão.|Shows who tried to open a shared file without permission.||
17.6.2:dc2019|medio|auditoria||[{"guid":"{0CCE9224-69AE-11D9-BED3-505054503030}","nome":"File Share","valor":3}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar acesso a compartilhamentos|Audit access to shares|Cada acesso ao SYSVOL gera evento; confira o tamanho do log e o SIEM.|Every access to SYSVOL generates an event; check the log size and the SIEM.|Registra o acesso às pastas compartilhadas, inclusive as administrativas, usadas para se espalhar pela rede.|Records access to shared folders, including administrative ones, used to spread through the network.||
17.6.2:w11,ms2022,ms2019,ms2016,ms2012|baixo|auditoria||[{"guid":"{0CCE9224-69AE-11D9-BED3-505054503030}","nome":"File Share","valor":3}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar acesso a compartilhamentos|Audit access to shares|||Registra o acesso às pastas compartilhadas, inclusive as administrativas, usadas para se espalhar pela rede.|Records access to shared folders, including administrative ones, used to spread through the network.||
17.6.3|baixo|auditoria||[{"guid":"{0CCE9227-69AE-11D9-BED3-505054503030}","nome":"Other Object Access Events","valor":3}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar tarefas agendadas e outros objetos|Audit scheduled tasks and other objects|||Inclui tarefas agendadas, um jeito comum de um invasor continuar na máquina.|Includes scheduled tasks, a common way for an intruder to stay on the machine.||
17.6.4|baixo|auditoria||[{"guid":"{0CCE9245-69AE-11D9-BED3-505054503030}","nome":"Removable Storage","valor":3}]|17.6 Auditoria: arquivos e objetos|17.6 Audit: files and objects|Auditar pen drives e discos removíveis|Audit USB sticks and removable drives|||Diz que arquivos foram lidos ou gravados em pen drive, por onde dados saem e vírus entram.|Tells which files were read from or written to USB sticks, where data leaves and viruses come in.||
17.7.1:dc2019,ms2022,ms2016|baixo|auditoria||[{"guid":"{0CCE922F-69AE-11D9-BED3-505054503030}","nome":"Audit Policy Change","valor":3}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar mudanças na própria auditoria|Audit changes to auditing itself|||Quem quer agir sem ser visto desliga a auditoria primeiro. Isso precisa ficar registrado.|Whoever wants to act unseen turns off auditing first. That needs to be on record.||
17.7.1:w11,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE922F-69AE-11D9-BED3-505054503030}","nome":"Audit Policy Change","valor":1}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar mudanças na própria auditoria|Audit changes to auditing itself|||Quem quer agir sem ser visto desliga a auditoria primeiro. Isso precisa ficar registrado.|Whoever wants to act unseen turns off auditing first. That needs to be on record.||
17.7.2|baixo|auditoria||[{"guid":"{0CCE9230-69AE-11D9-BED3-505054503030}","nome":"Authentication Policy Change","valor":1}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar mudanças nas regras de autenticação|Audit changes to authentication rules|||Mudança em confiança entre domínios ou nas regras do Kerberos afeta o acesso de todos.|Changes to domain trusts or Kerberos rules affect everyone's access.||
17.7.3|baixo|auditoria||[{"guid":"{0CCE9231-69AE-11D9-BED3-505054503030}","nome":"Authorization Policy Change","valor":1}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar mudanças nos direitos das contas|Audit changes to account rights|||Registra direitos dados ou tirados de contas, que podem criar um administrador disfarçado.|Records rights given to or taken from accounts, which can create a disguised administrator.||
17.7.4|baixo|auditoria||[{"guid":"{0CCE9232-69AE-11D9-BED3-505054503030}","nome":"MPSSVC Rule-Level Policy Change","valor":3}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar mudanças nas regras do firewall|Audit firewall rule changes|||Mostra regra de firewall criada, mudada ou apagada, inclusive por programa.|Shows firewall rules created, changed or deleted, including by programs.||
17.7.5|baixo|auditoria||[{"guid":"{0CCE9234-69AE-11D9-BED3-505054503030}","nome":"Other Policy Change Events","valor":2}]|17.7 Auditoria: mudança de política|17.7 Audit: policy change|Auditar falhas em outras políticas|Audit failures in other policies|||Cobre mudanças em políticas de cifra e filtragem que não aparecem nas outras categorias.|Covers changes to encryption and filtering policies that do not appear in the other categories.||
17.8.1:ms2019|baixo|auditoria||[{"guid":"{0CCE9228-69AE-11D9-BED3-505054503030}","nome":"Sensitive Privilege Use","valor":1}]|17.8 Auditoria: uso de direitos|17.8 Audit: privilege use|Auditar uso de direitos sensíveis|Audit the use of sensitive rights|||Aponta o uso de direitos perigosos, como depurar processos ou restaurar arquivos.|Points out the use of dangerous rights, such as debugging processes or restoring files.||
17.8.1:w11,dc2019,ms2022,ms2016,ms2012|baixo|auditoria||[{"guid":"{0CCE9228-69AE-11D9-BED3-505054503030}","nome":"Sensitive Privilege Use","valor":3}]|17.8 Auditoria: uso de direitos|17.8 Audit: privilege use|Auditar uso de direitos sensíveis|Audit the use of sensitive rights|||Aponta o uso de direitos perigosos, como depurar processos ou restaurar arquivos.|Points out the use of dangerous rights, such as debugging processes or restoring files.||
17.9.1|baixo|auditoria||[{"guid":"{0CCE9213-69AE-11D9-BED3-505054503030}","nome":"IPsec Driver","valor":3}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar o driver IPsec|Audit the IPsec driver|||Pacotes recusados pelo IPsec podem ser erro de configuração ou alguém forjando tráfego.|Packets refused by IPsec may be a configuration error or someone forging traffic.||
17.9.2|baixo|auditoria||[{"guid":"{0CCE9214-69AE-11D9-BED3-505054503030}","nome":"Other System Events","valor":3}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar outros eventos do sistema|Audit other system events|||Registra o firewall parando ou voltando e problemas com chaves de cifra.|Records the firewall stopping or coming back and problems with encryption keys.||
17.9.3:dc2019|baixo|auditoria||[{"guid":"{0CCE9210-69AE-11D9-BED3-505054503030}","nome":"Security State Change","valor":3}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar partida e mudança de hora|Audit startup and time changes|||Marca quando a máquina ligou e quando o relógio mudou, dois pontos de apoio de qualquer linha do tempo.|Marks when the machine started and when the clock changed, two anchor points of any timeline.||
17.9.3:w11,ms2022,ms2019,ms2016,ms2012|baixo|auditoria||[{"guid":"{0CCE9210-69AE-11D9-BED3-505054503030}","nome":"Security State Change","valor":1}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar partida e mudança de hora|Audit startup and time changes|||Marca quando a máquina ligou e quando o relógio mudou, dois pontos de apoio de qualquer linha do tempo.|Marks when the machine started and when the clock changed, two anchor points of any timeline.||
17.9.4:dc2019|baixo|auditoria||[{"guid":"{0CCE9211-69AE-11D9-BED3-505054503030}","nome":"Security System Extension","valor":3}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar serviços e módulos instalados|Audit installed services and modules|||Avisa quando um serviço ou módulo de autenticação é instalado, caminho usado para se fixar na máquina.|Tells when a service or authentication module is installed, a path used to settle in on the machine.||
17.9.4:w11,ms2022,ms2019,ms2016,ms2012|baixo|auditoria||[{"guid":"{0CCE9211-69AE-11D9-BED3-505054503030}","nome":"Security System Extension","valor":1}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar serviços e módulos instalados|Audit installed services and modules|||Avisa quando um serviço ou módulo de autenticação é instalado, caminho usado para se fixar na máquina.|Tells when a service or authentication module is installed, a path used to settle in on the machine.||
17.9.5|baixo|auditoria||[{"guid":"{0CCE9212-69AE-11D9-BED3-505054503030}","nome":"System Integrity","valor":3}]|17.9 Auditoria: sistema|17.9 Audit: system|Auditar a integridade do sistema|Audit system integrity|||Acusa arquivo do sistema alterado e falha na própria auditoria.|Reports altered system files and failures in auditing itself.||
18.1.1.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Personalization","nome":"NoLockScreenCamera","op":"eq","tipo":"REG_DWORD","valor":1}]|18.1 Painel de Controle|18.1 Control Panel|Impedir câmera na tela de bloqueio|Prevent the camera on the lock screen|||Com a tela bloqueada ninguém se identificou, então a câmera não deve estar disponível.|With the screen locked no one has identified themselves, so the camera should not be available.||
18.1.1.2|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Personalization","nome":"NoLockScreenSlideshow","op":"eq","tipo":"REG_DWORD","valor":1}]|18.1 Painel de Controle|18.1 Control Panel|Impedir apresentação de fotos na tela de bloqueio|Prevent slide shows on the lock screen|||As fotos da apresentação podem mostrar algo interno a quem passa pela mesa.|The slide show photos may show something internal to whoever passes by the desk.||
18.1.2.2:dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization","nome":"AllowInputPersonalization","op":"eq","tipo":"REG_DWORD","valor":0}]|18.1 Painel de Controle|18.1 Control Panel|Desligar o reconhecimento de fala online|Turn off online speech recognition|||O reconhecimento de fala na internet manda a voz da pessoa para fora, e nela pode ir assunto da empresa.|Online speech recognition sends the person's voice out, and company matters may go with it.||
18.1.2.2:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\InputPersonalization","nome":"AllowInputPersonalization","op":"eq","tipo":"REG_DWORD","valor":0}]|18.1 Painel de Controle|18.1 Control Panel|Desligar o reconhecimento de fala online|Turn off online speech recognition|O ditado por voz (Win+H) deixa de funcionar.|Voice typing (Win+H) stops working.|O reconhecimento de fala na internet manda a voz da pessoa para fora, e nela pode ir assunto da empresa.|Online speech recognition sends the person's voice out, and company matters may go with it.||
18.3.1:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\GPExtensions\\{D76B9641-3288-4f75-942D-087DE603E3EA}","nome":"DllName","op":"existe","tipo":"REG_SZ","valor":null}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: ter o programa instalado|Legacy LAPS: have the program installed|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|O LAPS novo não existe nesta versão do Windows. Sem o antigo, a senha de administrador local tende a ser a mesma em todo lugar.|The new LAPS does not exist in this version of Windows. Without the old one, the local administrator password tends to be the same everywhere.|Instale o LAPS antigo (LAPS.x64.msi) neste servidor. Antes, estenda o schema do AD e dê a permissão na OU.|Install legacy LAPS (LAPS.x64.msi) on this server. First, extend the AD schema and grant permission on the OU.
18.3.2:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd","nome":"PwdExpirationProtectionEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: não aceitar prazo maior que o da política|Legacy LAPS: do not accept a longer age than the policy|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|Impede que alguém estique a validade da senha de uma máquina e a deixe sem troca.|Prevents someone from stretching a machine's password age and leaving it unchanged.||
18.3.3:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft Services\\AdmPwd","nome":"AdmPwdEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: ligar a troca automática de senha|Legacy LAPS: turn on automatic password change|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|Cada servidor passa a ter uma senha de administrador própria. Uma senha vazada não abre os outros.|Each server gets its own administrator password. One leaked password does not open the others.||
18.3.4:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd","nome":"PasswordComplexity","op":"eq","tipo":"REG_DWORD","valor":4}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: usar todos os tipos de caractere|Legacy LAPS: use every character type|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|A senha é gerada pela máquina e ninguém a decora, então pode usar todo tipo de caractere.|The password is generated by the machine and no one memorizes it, so it can use every type of character.||
18.3.5:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd","limite":15,"nome":"PasswordLength","op":"min","tipo":"REG_DWORD","valor":15}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: senha com 15 caracteres ou mais|Legacy LAPS: password of 15 characters or more|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|Senha longa resiste a quem copia o hash e tenta quebrar com calma em outro computador.|A long password resists whoever copies the hash and tries to crack it calmly on another computer.||
18.3.6:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft Services\\AdmPwd","limite":30,"nome":"PasswordAgeDays","op":"max","tipo":"REG_DWORD","valor":30}]|18.3 LAPS antigo (AdmPwd)|18.3 Legacy LAPS (AdmPwd)|LAPS antigo: trocar a senha a cada 30 dias|Legacy LAPS: change the password every 30 days|Precisa do LAPS antigo (AdmPwd) instalado, do schema do AD estendido e de permissão na OU; sem isso nada acontece.|Needs legacy LAPS (AdmPwd) installed, the AD schema extended and permission on the OU; without that nothing happens.|Quem viu a senha num atendimento perde o acesso na próxima troca, no máximo em um mês.|Whoever saw the password during a support call loses access at the next change, within a month at most.||
18.4.1:w11,ms2022,ms2019,ms2016,ms2012|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"LocalAccountTokenFilterPolicy","op":"eq","tipo":"REG_DWORD","valor":0}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Tirar o poder de conta local que entra pela rede|Remove the power of local accounts that come in over the network|Administração remota com conta local deixa de funcionar. Ansible, ManageEngine e suporte que entram com conta local administradora perdem o acesso.|Remote administration with a local account stops working. Ansible, ManageEngine and support that sign in with a local administrator account lose access.|Uma senha local repetida em várias máquinas deixa o invasor administrar todas pela rede. Este filtro tira o poder dela nesse caminho.|A local password repeated on several machines lets an intruder administer them all over the network. This filter takes away its power on that path.||
18.4.2|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10","nome":"Start","op":"eq","tipo":"REG_DWORD","valor":4}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Desligar o cliente SMB 1|Turn off the SMB 1 client|Acesso a servidor que só fala SMBv1 (NAS e copiadora antigos) para.|Access to servers that only speak SMBv1 (old NAS and copiers) stops.|O SMB 1 é o protocolo do WannaCry. Sem o cliente, a máquina não fala com servidor que ainda dependa dele.|SMB 1 is the WannaCry protocol. Without the client, the machine does not talk to servers that still depend on it.||
18.4.3|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters","nome":"SMB1","op":"eq","tipo":"REG_DWORD","valor":0}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Desligar o servidor SMB 1|Turn off the SMB 1 server|Cliente que só fala SMBv1 deixa de acessar os compartilhamentos.|Clients that only speak SMBv1 lose access to the shares.|Desliga o lado servidor do SMB 1, antigo, sem proteção moderna e explorado em ataques conhecidos.|Turns off the server side of SMB 1, old, without modern protection and exploited in known attacks.||
18.4.4:ms2012 18.4.5:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\kernel","nome":"DisableExceptionChainValidation","op":"eq","tipo":"REG_DWORD","valor":0}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Ligar a proteção SEHOP|Turn on SEHOP protection|Programa de 32 bits muito antigo pode fechar sozinho.|Very old 32-bit programs may close by themselves.|Impede uma técnica antiga que desvia o programa pelo tratamento de erros dele.|Prevents an old technique that hijacks a program through its error handling.||
18.4.4:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Cryptography\\Wintrust\\Config","nome":"EnableCertPaddingCheck","op":"eq","tipo":"REG_DWORD","valor":1},{"chave":"HKLM\\SOFTWARE\\Wow6432Node\\Microsoft\\Cryptography\\Wintrust\\Config","nome":"EnableCertPaddingCheck","op":"eq","tipo":"REG_DWORD","valor":1}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Conferir com rigor a assinatura de programas|Check program signatures strictly|Instalador antigo com assinatura fora do padrão é recusado.|Old installers with a non-standard signature are refused.|Dá para acrescentar código a um programa assinado sem invalidar a assinatura. A verificação rígida recusa esse arquivo.|Code can be added to a signed program without invalidating the signature. The strict check refuses that file.||
18.4.5:ms2012 18.4.6:dc2019,ms2019,ms2016|critico|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa","nome":"RunAsPPL","op":"eq","tipo":"REG_DWORD","valor":1}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Proteger a memória do LSASS|Protect LSASS memory|Plugins de autenticação e antivírus antigos deixam de carregar no LSASS. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Old authentication plug-ins and antivirus stop loading in LSASS. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|O LSASS passa a recusar que outros programas leiam sua memória, onde estão as credenciais.|LSASS now refuses to let other programs read its memory, where the credentials are.||
18.4.6:w11,ms2022,ms2012 18.4.7:dc2019,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters","nome":"NodeType","op":"eq","tipo":"REG_DWORD","valor":2}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Não perguntar nomes NetBIOS a toda a rede|Do not ask the whole network for NetBIOS names|Afeta descoberta de nomes em rede sem DNS (impressoras, NAS e aparelhos antigos).|Affects name discovery on networks without DNS (printers, NAS and old devices).|A máquina deixa de gritar nomes NetBIOS na rede, pergunta que qualquer vizinho mal-intencionado poderia responder.|The machine stops shouting NetBIOS names on the network, a question any malicious neighbor could answer.||
18.4.7:w11,ms2012 18.4.8:dc2019,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest","nome":"UseLogonCredential","op":"eq","tipo":"REG_DWORD","valor":0}]|18.4 Guia de segurança da Microsoft|18.4 Microsoft security guide|Impedir o WDigest de guardar senha na memória|Prevent WDigest from keeping passwords in memory|||O WDigest mantinha a senha aberta na memória, pronta para ser lida por ferramentas de ataque.|WDigest kept the clear-text password in memory, ready to be read by attack tools.||
18.5.1|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","nome":"AutoAdminLogon","op":"eq","tipo":"REG_SZ","valor":"0"}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Desligar o logon automático|Turn off automatic logon|Totens e painéis com logon automático param de entrar sozinhos.|Kiosks and panels with automatic logon stop signing in by themselves.|No logon automático a senha fica guardada no registro e a máquina abre para quem apertar o botão.|With automatic logon the password is stored in the registry and the machine opens to whoever presses the button.||
18.5.2|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Tcpip6\\Parameters","nome":"DisableIPSourceRouting","op":"eq","tipo":"REG_DWORD","valor":2}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Recusar rota escolhida pelo remetente (IPv6)|Refuse routes chosen by the sender (IPv6)|||Quem envia não deve escolher o caminho do pacote. Isso serve para contornar o firewall da rede.|The sender should not choose the packet's path. That is used to get around the network firewall.||
18.5.3|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters","nome":"DisableIPSourceRouting","op":"eq","tipo":"REG_DWORD","valor":2}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Recusar rota escolhida pelo remetente (IPv4)|Refuse routes chosen by the sender (IPv4)|||O mesmo cuidado no IPv4: rota escolhida pelo remetente é descartada.|The same care on IPv4: a route chosen by the sender is discarded.||
18.5.4:dc2019,ms2022,ms2019,ms2016,ms2012 18.5.5:w11|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters","nome":"EnableICMPRedirect","op":"eq","tipo":"REG_DWORD","valor":0}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Ignorar redirecionamento de rota por ICMP|Ignore route redirection over ICMP|||Um aviso ICMP falso poderia mudar a rota e fazer o tráfego passar pela máquina do atacante.|A fake ICMP notice could change the route and send traffic through the attacker's machine.||
18.5.6:dc2019,ms2022,ms2019,ms2016,ms2012 18.5.7:w11|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Services\\NetBT\\Parameters","nome":"nonamereleaseondemand","op":"eq","tipo":"REG_DWORD","valor":1}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Ignorar pedido para largar o nome NetBIOS|Ignore requests to release the NetBIOS name|||Sem isto, um pacote na rede convence a máquina a abandonar o próprio nome e ficar inacessível.|Without this, a packet on the network convinces the machine to give up its own name and become unreachable.||
18.5.8:dc2019,ms2022,ms2019,ms2016,ms2012 18.5.9:w11|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager","nome":"SafeDllSearchMode","op":"eq","tipo":"REG_DWORD","valor":1}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Procurar DLL primeiro nas pastas do sistema|Look for DLLs in the system folders first|||O Windows procura as bibliotecas primeiro nas pastas do sistema, e não na pasta onde alguém pode ter plantado uma falsa.|Windows looks for libraries in the system folders first, not in the folder where someone may have planted a fake one.||
18.5.9:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon","maximo":5,"minimo":0,"nome":"ScreenSaverGracePeriod","op":"faixa","tipo":"REG_SZ","valor":"5"}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Bloquear logo que a proteção de tela aparece|Lock as soon as the screen saver appears|||Esse intervalo é o tempo em que a tela volta sem pedir senha. Curto, não dá chance a quem passa por perto.|This interval is how long the screen comes back without asking for a password. Kept short, it gives passers-by no chance.||
18.5.11:dc2019,ms2022,ms2019 18.5.12:w11,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Services\\Eventlog\\Security","limite":90,"nome":"WarningLevel","op":"max","tipo":"REG_DWORD","valor":90}]|18.5 Ajustes antigos (MSS)|18.5 Legacy settings (MSS)|Avisar quando o log de segurança chegar a 90%|Warn when the security log reaches 90%|||Avisa antes de o log de segurança encher, a tempo de guardar o conteúdo.|Warns before the security log fills up, in time to save its content.||
18.6.4.1:ms2012 18.6.4.2:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"aceitos":[0,2],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient","nome":"EnableNetbios","op":"em","tipo":"REG_DWORD","valor":2}]|18.6 Rede|18.6 Network|Desligar NetBIOS em rede pública|Turn off NetBIOS on public networks|Afeta descoberta de nomes em rede sem DNS (impressoras, NAS e aparelhos antigos).|Affects name discovery on networks without DNS (printers, NAS and old devices).|A resolução por NetBIOS aceita resposta de qualquer um e costuma ser usada para capturar autenticação.|NetBIOS resolution accepts anyone's answer and is often used to capture authentication.||
18.6.4.1:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\DNSClient","nome":"EnableMDNS","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Desligar a resolução de nomes por mDNS|Turn off name resolution over mDNS|Impressoras e telas sem fio deixam de aparecer sozinhas.|Wireless printers and displays no longer show up by themselves.|O mDNS pergunta nomes a toda a rede local e acredita na primeira resposta, mesmo que seja falsa.|mDNS asks the whole local network for names and believes the first answer, even a false one.||
18.6.4.2:ms2012 18.6.4.4:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient","nome":"EnableMulticast","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Desligar a resolução de nomes por LLMNR|Turn off name resolution over LLMNR|Afeta descoberta de nomes em rede sem DNS (impressoras, NAS e aparelhos antigos).|Affects name discovery on networks without DNS (printers, NAS and old devices).|O LLMNR é o alvo preferido de ferramentas que respondem no lugar do servidor e recolhem senhas.|LLMNR is the favorite target of tools that answer in the server's place and collect passwords.||
18.6.7.1:ms2022 18.6.7.6:w11|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","nome":"MinSmb2Dialect","op":"eq","tipo":"REG_DWORD","valor":785}]|18.6 Rede|18.6 Network|Servidor SMB: aceitar só a versão 3.1.1|SMB server: accept version 3.1.1 only|Exige SMB 3.1.1: Windows Server 2012 R2 e boa parte dos NAS ficam fora.|Requires SMB 3.1.1: Windows Server 2012 R2 and many NAS devices are left out.|Versões antigas do SMB podem ser forçadas por quem está no caminho. Na 3.1.1 a negociação é protegida.|Old SMB versions can be forced by whoever is on the path. In 3.1.1 the negotiation is protected.||
18.6.7.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","nome":"AuditClientDoesNotSupportEncryption","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Servidor SMB: registrar cliente sem cifra|SMB server: log clients without encryption|||Aponta quais clientes não sabem cifrar, para tratar antes de tornar a cifra obrigatória.|Points out which clients cannot encrypt, to be handled before making encryption mandatory.||
18.6.7.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","nome":"AuditClientDoesNotSupportSigning","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Servidor SMB: registrar cliente sem assinatura|SMB server: log clients without signing|||Lista clientes que não assinam o tráfego. São eles que vão parar quando a assinatura for exigida.|Lists clients that do not sign their traffic. They are the ones that will stop when signing is required.||
18.6.7.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","nome":"AuditInsecureGuestLogon","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Servidor SMB: registrar logon de convidado|SMB server: log guest logons|||Registra quando alguém entra num compartilhamento como convidado, sem dizer quem é.|Records when someone enters a share as a guest, without saying who they are.||
18.6.7.4:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","nome":"EnableAuthRateLimiter","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Servidor SMB: frear tentativas de senha|SMB server: slow down password attempts|||Põe uma espera depois de cada senha errada no SMB, o que torna inviável testar milhares delas.|Adds a wait after each wrong password on SMB, which makes testing thousands of them impractical.||
18.6.7.5:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Bowser","nome":"EnableMailslots","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Servidor SMB: desligar mailslots remotos|SMB server: turn off remote mailslots|Afeta descoberta de nomes em rede sem DNS (impressoras, NAS e aparelhos antigos).|Affects name discovery on networks without DNS (printers, NAS and old devices).|Mailslot é um mecanismo de mensagens dos anos 90, sem autenticação nem cifra.|Mailslots are a messaging mechanism from the 90s, with no authentication or encryption.||
18.6.7.7:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer","limite":2000,"nome":"InvalidAuthenticationDelayTimeInMs","op":"min","tipo":"REG_DWORD","valor":2000}]|18.6 Rede|18.6 Network|Servidor SMB: esperar 2 segundos a cada senha errada|SMB server: wait 2 seconds after each wrong password|||Define a espera a cada senha errada. Dois segundos não incomodam a pessoa e travam o ataque.|Defines the wait after each wrong password. Two seconds do not bother people and stall the attack.||
18.6.8.1:dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"AllowInsecureGuestAuth","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Cliente SMB: recusar acesso como convidado|SMB client: refuse guest access|||Um servidor falso poderia oferecer acesso de convidado e entregar arquivos adulterados sem que nada avisasse.|A fake server could offer guest access and deliver tampered files without any warning.||
18.6.8.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"AuditInsecureGuestLogon","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Cliente SMB: registrar logon de convidado|SMB client: log guest logons|||Mostra quando esta máquina abre pasta em algum servidor sem se identificar.|Shows when this machine opens a folder on some server without identifying itself.||
18.6.8.2:ms2022 18.6.8.7:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"RequireEncryption","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Cliente SMB: exigir cifra|SMB client: require encryption|Só conecta a servidor com SMB 3 cifrado: NAS e scanner comuns ficam fora.|Only connects to servers with encrypted SMB 3: ordinary NAS and scanners are left out.|Os arquivos passam cifrados pela rede, e quem escuta o tráfego não lê o conteúdo.|Files travel encrypted over the network, and whoever listens to the traffic does not read the content.||
18.6.8.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"AuditServerDoesNotSupportEncryption","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Cliente SMB: registrar servidor sem cifra|SMB client: log servers without encryption|||Aponta servidores que ainda não cifram o tráfego de arquivos.|Points out servers that do not encrypt file traffic yet.||
18.6.8.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"AuditServerDoesNotSupportSigning","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Cliente SMB: registrar servidor sem assinatura|SMB client: log servers without signing|||Aponta servidores sem assinatura, que deixariam de abrir quando ela for obrigatória.|Points out servers without signing, which would no longer open once it is mandatory.||
18.6.8.4:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"AllowInsecureGuestAuth","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Cliente SMB: recusar acesso como convidado|SMB client: refuse guest access|Pasta de rede ou NAS que abre sem senha deixa de abrir.|Network folders or NAS that open without a password no longer open.|Um servidor falso poderia oferecer acesso de convidado e entregar arquivos adulterados sem que nada avisasse.|A fake server could offer guest access and deliver tampered files without any warning.||
18.6.8.5:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkProvider","nome":"EnableMailslots","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Cliente SMB: desligar mailslots remotos|SMB client: turn off remote mailslots|Afeta descoberta de nomes em rede sem DNS (impressoras, NAS e aparelhos antigos).|Affects name discovery on networks without DNS (printers, NAS and old devices).|No lado cliente, evita que a máquina ainda use esse mecanismo antigo e sem proteção.|On the client side, prevents the machine from still using this old, unprotected mechanism.||
18.6.8.6:w11|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation","nome":"MinSmb2Dialect","op":"eq","tipo":"REG_DWORD","valor":785}]|18.6 Rede|18.6 Network|Cliente SMB: aceitar só a versão 3.1.1|SMB client: accept version 3.1.1 only|Exige SMB 3.1.1: Windows Server 2012 R2 e boa parte dos NAS ficam fora.|Requires SMB 3.1.1: Windows Server 2012 R2 and many NAS devices are left out.|O cliente recusa servidores que só falam versões antigas, sem a negociação protegida.|The client refuses servers that only speak old versions, without protected negotiation.||
18.6.11.2|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections","nome":"NC_AllowNetBridge_NLA","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Proibir ponte entre redes no domínio|Forbid network bridges in the domain|||Uma ponte entre duas redes leva tráfego de fora para dentro sem passar pelo firewall da empresa.|A bridge between two networks carries outside traffic in without going through the company firewall.||
18.6.11.3:dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections","nome":"NC_ShowSharedAccessUI","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Proibir compartilhar a internet no domínio|Forbid internet sharing in the domain|||Compartilhar a conexão cria uma rede escondida atrás da máquina, que ninguém administra.|Sharing the connection creates a hidden network behind the machine that no one manages.||
18.6.11.3:ms2012 18.6.11.4:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Network Connections","nome":"NC_StdDomainUserSetLocation","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Pedir administrador para mudar o tipo da rede|Require an administrator to change the network type|||Dizer que uma rede é confiável afrouxa o firewall. Essa decisão precisa de um administrador.|Saying a network is trusted loosens the firewall. That decision needs an administrator.||
18.6.11.3:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Network Connections","nome":"NC_ShowSharedAccessUI","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Proibir compartilhar a internet no domínio|Forbid internet sharing in the domain|O hotspot móvel e o compartilhamento de conexão deixam de funcionar.|The mobile hotspot and connection sharing stop working.|Compartilhar a conexão cria uma rede escondida atrás da máquina, que ninguém administra.|Sharing the connection creates a hidden network behind the machine that no one manages.||
18.6.14.1|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkProvider\\HardenedPaths","nome":"\\\\*\\NETLOGON","op":"eq","tipo":"REG_SZ","valor":"RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\NetworkProvider\\HardenedPaths","nome":"\\\\*\\SYSVOL","op":"eq","tipo":"REG_SZ","valor":"RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"}]|18.6 Rede|18.6 Network|Conferir o servidor ao abrir NETLOGON e SYSVOL|Verify the server when opening NETLOGON and SYSVOL|SYSVOL e NETLOGON passam a exigir autenticação mútua, assinatura e cifra.|SYSVOL and NETLOGON now require mutual authentication, signing and encryption.|A máquina confere se está mesmo falando com o controlador antes de baixar scripts e GPOs. Sem isso, um servidor falso roda código nela.|The machine checks that it is really talking to the controller before downloading scripts and GPOs. Without that, a fake server runs code on it.||
18.6.21.1:ms2016,ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy","nome":"fMinimizeConnections","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Desligar o Wi-Fi quando há cabo|Turn Wi-Fi off when a cable is connected|O Wi-Fi desliga quando há cabo conectado.|Wi-Fi turns off when a cable is connected.|Ligada à rede da empresa e a outra ao mesmo tempo, a máquina vira um atalho entre as duas.|Connected to the company network and to another at the same time, the machine becomes a shortcut between the two.||
18.6.21.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy","nome":"fMinimizeConnections","op":"eq","tipo":"REG_DWORD","valor":3}]|18.6 Rede|18.6 Network|Desligar o Wi-Fi quando há cabo|Turn Wi-Fi off when a cable is connected|O Wi-Fi desliga quando há cabo conectado.|Wi-Fi turns off when a cable is connected.|Ligada à rede da empresa e a outra ao mesmo tempo, a máquina vira um atalho entre as duas.|Connected to the company network and to another at the same time, the machine becomes a shortcut between the two.||
18.6.21.2:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy","nome":"fBlockNonDomain","op":"eq","tipo":"REG_DWORD","valor":1}]|18.6 Rede|18.6 Network|Impedir rede de fora junto com a do domínio|Prevent outside networks along with the domain one|Com a rede do domínio ativa, outras redes ficam bloqueadas.|With the domain network active, other networks are blocked.|Impede que alguém entre no Wi-Fi do vizinho ou do celular com o cabo da empresa ainda conectado.|Prevents anyone from joining a neighbor's or phone's Wi-Fi with the company cable still connected.||
18.6.23.2.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\WcmSvc\\wifinetworkmanager\\config","nome":"AutoConnectAllowedOEM","op":"eq","tipo":"REG_DWORD","valor":0}]|18.6 Rede|18.6 Network|Não entrar sozinho em redes Wi-Fi abertas|Do not join open Wi-Fi networks automatically|||Entrar sozinho em redes abertas põe a máquina numa rede que pode ter sido montada para enganar.|Joining open networks automatically puts the machine on a network that may have been set up to deceive.||
18.7.1:ms2022,ms2019,ms2016|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers","nome":"RegisterSpoolerRemoteRpcEndPoint","op":"eq","tipo":"REG_DWORD","valor":2}]|18.7 Impressoras|18.7 Printers|Spooler: recusar conexões de outras máquinas|Spooler: refuse connections from other machines|Servidor de impressão deixa de atender as estações.|The print server stops serving the workstations.|Quem não é servidor de impressão não precisa receber conexão no spooler, serviço com histórico de falhas graves.|What is not a print server does not need to accept connections to the spooler, a service with a history of serious flaws.||
18.7.1:w11,dc2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers","nome":"RegisterSpoolerRemoteRpcEndPoint","op":"eq","tipo":"REG_DWORD","valor":2}]|18.7 Impressoras|18.7 Printers|Spooler: recusar conexões de outras máquinas|Spooler: refuse connections from other machines|A máquina deixa de compartilhar impressoras.|The machine stops sharing printers.|Quem não é servidor de impressão não precisa receber conexão no spooler, serviço com histórico de falhas graves.|What is not a print server does not need to accept connections to the spooler, a service with a history of serious flaws.||
18.7.2|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers","nome":"RedirectionguardPolicy","op":"eq","tipo":"REG_DWORD","valor":1}]|18.7 Impressoras|18.7 Printers|Spooler: ligar a proteção contra redirecionamento|Spooler: turn on redirection protection|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|Impede que o spooler siga atalhos criados por usuário comum e acabe mexendo em arquivos do sistema.|Prevents the spooler from following shortcuts created by standard users and ending up changing system files.||
18.7.3:ms2012 18.7.9:dc2019,ms2022,ms2019,ms2016 18.7.10:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint","nome":"RestrictDriverInstallationToAdministrators","op":"eq","tipo":"REG_DWORD","valor":1}]|18.7 Impressoras|18.7 Printers|Só administrador instala driver de impressora|Only administrators install printer drivers|Usuário comum deixa de instalar impressora de rede.|Standard users can no longer install network printers.|Um driver de impressora roda com poder de sistema. Foi assim que o PrintNightmare virou administrador.|A printer driver runs with system power. That is how PrintNightmare became administrator.||
18.7.3:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC","nome":"RpcUseNamedPipeProtocol","op":"eq","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Impressão: usar RPC por TCP na saída|Printing: use RPC over TCP on outbound connections|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|A impressão pela rede passa a usar RPC sobre TCP, sem depender dos pipes, visados em ataques de relay.|Network printing now uses RPC over TCP, without depending on pipes, a target of relay attacks.||
18.7.4:ms2012 18.7.10:dc2019,ms2022,ms2019,ms2016 18.7.11:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers","nome":"CopyFilesPolicy","op":"eq","tipo":"REG_DWORD","valor":1}]|18.7 Impressoras|18.7 Printers|Aceitar só perfil de cor junto da impressora|Accept only color profiles with the printer|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|Junto da impressora podem vir arquivos de fora. Limitar aos perfis de cor evita receber uma biblioteca maliciosa.|Files from outside may come along with the printer. Limiting them to color profiles avoids receiving a malicious library.||
18.7.4:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC","nome":"RpcAuthentication","op":"eq","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Impressão: autenticar o RPC na saída|Printing: authenticate outbound RPC|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|Mantém a autenticação ao falar com servidores de impressão, para não aceitar um que se faça passar por outro.|Keeps authentication when talking to print servers, so as not to accept one posing as another.||
18.7.5:ms2012 18.7.11:dc2019,ms2022,ms2019,ms2016 18.7.12:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint","nome":"NoWarningNoElevationOnInstall","op":"eq","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Pedir confirmação ao instalar driver de impressora|Ask for confirmation when installing a printer driver|Instalar driver de impressora passa a pedir elevação.|Installing a printer driver now asks for elevation.|Instalar o driver de uma impressora nova pede confirmação de administrador, em vez de acontecer em silêncio.|Installing the driver of a new printer asks for administrator confirmation instead of happening silently.||
18.7.5:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC","nome":"RpcProtocols","op":"eq","tipo":"REG_DWORD","valor":5}]|18.7 Impressoras|18.7 Printers|Impressão: receber RPC só por TCP|Printing: receive RPC over TCP only|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|O spooler só recebe conexões por TCP, e a entrada antiga por pipes fica fechada.|The spooler only accepts connections over TCP, and the old entry through pipes stays closed.||
18.7.6:ms2012 18.7.12:dc2019,ms2022,ms2019,ms2016 18.7.13:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint","nome":"UpdatePromptSettings","op":"eq","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Pedir confirmação ao atualizar driver de impressora|Ask for confirmation when updating a printer driver|Atualizar driver de impressora passa a pedir elevação.|Updating a printer driver now asks for elevation.|A atualização do driver também pede confirmação, para um servidor trocado não empurrar outro arquivo.|Updating the driver also asks for confirmation, so a swapped server cannot push another file.||
18.7.6:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"aceitos":[0,1],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC","nome":"ForceKerberosForRpc","op":"em","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Impressão: exigir autenticação de quem se conecta|Printing: require authentication from whoever connects|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|Quem se conecta ao spooler precisa se autenticar, com Kerberos sempre que der.|Whoever connects to the spooler has to authenticate, with Kerberos whenever possible.||
18.7.7:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\RPC","nome":"RpcTcpPort","op":"eq","tipo":"REG_DWORD","valor":0}]|18.7 Impressoras|18.7 Printers|Impressão: manter portas dinâmicas no RPC|Printing: keep dynamic ports for RPC|Muda como a estação fala com o servidor de impressão; teste com as impressoras em uso.|Changes how the workstation talks to the print server; test with the printers in use.|Zero mantém as portas dinâmicas padrão do Windows, em vez de uma porta fixa que ficaria conhecida.|Zero keeps Windows' default dynamic ports, instead of a fixed port that would become known.||
18.7.8:w11,dc2019,ms2022,ms2019,ms2016|alto|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print","nome":"RpcAuthnLevelPrivacyEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.7 Impressoras|18.7 Printers|Impressão: cifrar o RPC que chega|Printing: encrypt incoming RPC|Costuma estar em 0 de propósito, para contornar o erro 0x0000011b em impressora de rede. Teste antes.|Often set to 0 on purpose, to work around error 0x0000011b with network printers. Test first.|Cifra e autentica cada pacote que chega ao spooler, o que fecha uma falha conhecida de relay.|Encrypts and authenticates each packet that reaches the spooler, which closes a known relay flaw.||
18.9.3.1|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit","nome":"ProcessCreationIncludeCmdLine_Enabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Registrar a linha de comando dos programas|Log the command line of programs|||Saber que o PowerShell abriu diz pouco. A linha de comando mostra o que ele foi fazer.|Knowing that PowerShell started says little. The command line shows what it went to do.||
18.9.4.1|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters","nome":"AllowEncryptionOracle","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Recusar CredSSP sem correção|Refuse unpatched CredSSP|RDP para servidor sem o patch de CredSSP (2018) deixa de conectar.|RDP to servers without the CredSSP patch (2018) stops connecting.|Recusa o CredSSP sem correção, no qual alguém no meio da conexão executa comandos no servidor remoto.|Refuses unpatched CredSSP, in which someone in the middle of the connection runs commands on the remote server.||
18.9.4.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CredentialsDelegation","nome":"AllowProtectedCreds","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Permitir acesso remoto sem entregar a credencial|Allow remote access without handing over the credential|||Permite conectar a outra máquina sem deixar a senha lá, onde um invasor poderia pegá-la.|Allows connecting to another machine without leaving the password there, where an intruder could take it.||
18.9.5.1:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"EnableVirtualizationBasedSecurity","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Ligar a segurança por virtualização (VBS)|Turn on virtualization-based security (VBS)|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|Reserva uma área de memória isolada até do próprio Windows, onde ficam as proteções mais importantes.|Reserves a memory area isolated even from Windows itself, where the most important protections live.||
18.9.5.2:w11|critico|registro||[{"aceitos":[1,3],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"RequirePlatformSecurityFeatures","op":"em","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: exigir Secure Boot|VBS: require Secure Boot|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|O isolamento só vale se a inicialização for confiável. Por isso exige Secure Boot.|Isolation is only worth it if startup is trustworthy. That is why it requires Secure Boot.||
18.9.5.3:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"HypervisorEnforcedCodeIntegrity","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: proteger a integridade do kernel (HVCI)|VBS: protect kernel integrity (HVCI)|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|Só driver assinado e íntegro roda no kernel, e a checagem acontece fora do alcance de um invasor.|Only signed, intact drivers run in the kernel, and the check happens out of an intruder's reach.||
18.9.5.4:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"HVCIMATRequired","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: exigir firmware compatível|VBS: require compatible firmware|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|Evita ligar a proteção em máquina cujo firmware não a suporta e que poderia travar.|Avoids turning the protection on where the firmware does not support it and the machine could freeze.||
18.9.5.5:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"LsaCfgFlags","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: ligar o Credential Guard|VBS: turn on Credential Guard|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|Guarda os hashes e os tíquetes numa área isolada. Nem um administrador da máquina consegue extraí-los.|Keeps hashes and tickets in an isolated area. Not even a machine administrator can extract them.||
18.9.5.6:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"ConfigureSystemGuardLaunch","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: ligar a inicialização segura do System Guard|VBS: turn on System Guard secure launch|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|Mede a inicialização pelo hardware, para detectar um firmware adulterado.|Measures startup through hardware, to detect tampered firmware.||
18.9.5.7:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard","nome":"ConfigureKernelShadowStacksLaunch","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|VBS: proteger a pilha do kernel|VBS: protect the kernel stack|Depende de hardware e drivers compatíveis; driver antigo pode causar tela azul. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Depends on compatible hardware and drivers; old drivers may cause a blue screen. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|O processador guarda uma cópia dos endereços de retorno e para o ataque que tenta desviá-los no kernel.|The processor keeps a copy of return addresses and stops the attack that tries to hijack them in the kernel.||
18.9.7.2|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Device Metadata","nome":"PreventDeviceMetadataFromNetwork","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Não baixar aplicativo ao ligar um aparelho|Do not download an app when a device is connected|||Ligar um aparelho não deve baixar programa do fabricante sem que ninguém peça.|Connecting a device should not download the manufacturer's program without anyone asking.||
18.9.13.1|baixo|registro||[{"chave":"HKLM\\System\\CurrentControlSet\\Policies\\EarlyLaunch","nome":"DriverLoadPolicy","op":"eq","tipo":"REG_DWORD","valor":3}]|18.9 Sistema|18.9 System|Barrar driver ruim na partida|Block bad drivers at startup|||Barra na partida os drivers que o antivírus já reconhece como maus, antes que se escondam.|Blocks at startup the drivers the antivirus already knows are bad, before they hide.||
18.9.17.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\Policies","nome":"ClfsAuthenticationChecking","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Conferir a autenticidade dos logs CLFS|Check the authenticity of CLFS logs|Aplicação que move arquivos de log CLFS entre máquinas pode falhar.|Applications that move CLFS log files between machines may fail.|Confere se os arquivos de log do sistema foram mexidos por fora, caminho de falhas usadas para virar SYSTEM.|Checks whether the system log files were tampered with from outside, a path of flaws used to become SYSTEM.||
18.9.19.2:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Group Policy\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}","nome":"NoBackgroundPolicy","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Reaplicar as políticas também durante o uso|Reapply policies during use too|||Se alguém mudar uma política na mão, ela volta ao normal em minutos, e não só no próximo reinício.|If someone changes a policy by hand, it goes back to normal in minutes, not only at the next restart.||
18.9.19.2:w11,dc2019,ms2022,ms2019 18.9.19.4:ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Group Policy\\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}","nome":"NoBackgroundPolicy","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Reaplicar as regras de segurança em segundo plano|Reapply security rules in the background|||As regras de segurança voltam a ser aplicadas de tempos em tempos, e não só quando a máquina liga.|Security rules are applied again from time to time, not only when the machine starts.||
18.9.19.3:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Group Policy\\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}","nome":"NoGPOListChanges","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Reaplicar as políticas mesmo sem GPO nova|Reapply policies even without a new GPO|||Sem isto, o Windows só reaplica quando a GPO muda, e um ajuste feito na máquina fica de pé.|Without this, Windows only reapplies when the GPO changes, and an adjustment made on the machine stays.||
18.9.19.3:w11,dc2019,ms2022,ms2019 18.9.19.5:ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Group Policy\\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}","nome":"NoGPOListChanges","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Reaplicar as regras de segurança mesmo sem mudança|Reapply security rules even without changes|||Reaplica as regras mesmo sem mudança na GPO, o que desfaz o que alguém alterou na mão.|Reapplies the rules even without a GPO change, which undoes what someone changed by hand.||
18.9.19.4:dc2019,ms2022,ms2019 18.9.19.6:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"EnableCdp","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Não continuar tarefas em outros aparelhos|Do not continue tasks on other devices|||Continuar uma tarefa em outro aparelho espalha informação para fora da máquina gerenciada.|Continuing a task on another device spreads information outside the managed machine.||
18.9.19.4:ms2012 18.9.19.5:w11,dc2019,ms2022,ms2019 18.9.19.7:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"DisableBkGndGroupPolicy","op":"ausente","tipo":"REG_DWORD","valor":null}]|18.9 Sistema|18.9 System|Manter a atualização de GPO em segundo plano|Keep background GPO refresh|||Com a atualização em segundo plano, uma regra urgente chega sem esperar a pessoa sair.|With background refresh, an urgent rule arrives without waiting for the person to sign out.||
18.9.19.4:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"EnableCdp","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Não continuar tarefas em outros aparelhos|Do not continue tasks on other devices|Vincular ao Celular e o compartilhamento por proximidade param.|Phone Link and nearby sharing stop.|Continuar uma tarefa em outro aparelho espalha informação para fora da máquina gerenciada.|Continuing a task on another device spreads information outside the managed machine.||
18.9.20.1.1:dc2019,ms2022,ms2019,ms2016,ms2012 18.9.20.1.2:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Printers","nome":"DisableWebPnPDownload","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Não baixar driver de impressora por HTTP|Do not download printer drivers over HTTP|||Um driver baixado por HTTP pode ser trocado no caminho por outro.|A driver downloaded over HTTP can be swapped for another on the way.||
18.9.20.1.5:dc2019,ms2022,ms2019,ms2016,ms2012 18.9.20.1.6:w11|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","nome":"NoWebServices","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Não baixar listas de provedores da internet|Do not download provider lists from the internet|||Os assistentes de publicação buscam listas de empresas na internet sem necessidade no trabalho.|Publishing wizards fetch lists of companies from the internet, with no need at work.||
18.9.24.1:dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Kernel DMA Protection","nome":"DeviceEnumerationPolicy","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Barrar aparelho sem isolamento de memória (DMA)|Block devices without memory isolation (DMA)|Periférico Thunderbolt sem suporte a DMA protegido deixa de funcionar.|Thunderbolt peripherals without protected DMA support stop working.|Um aparelho ligado na porta certa pode ler a memória direto. Os que não aceitam isolamento ficam bloqueados.|A device plugged into the right port can read memory directly. Those that do not accept isolation are blocked.||
18.9.26.1:w11,ms2022,ms2019|alto|registro||[{"aceitos":[1,2],"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","nome":"BackupDirectory","op":"em","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|LAPS: guardar a senha local no diretório|LAPS: store the local password in the directory|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|O LAPS dá a cada máquina uma senha de administrador diferente e guarda no diretório. Uma senha vazada não abre as outras.|LAPS gives each machine a different administrator password and stores it in the directory. One leaked password does not open the others.||
18.9.26.2:w11,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","nome":"PasswordExpirationProtectionEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|LAPS: não deixar passar do prazo da senha|LAPS: do not go past the password age|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Ninguém consegue adiar a troca da senha local além do prazo da política.|No one can postpone changing the local password beyond the policy's limit.||
18.9.26.3:w11,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","nome":"ADPasswordEncryptionEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|LAPS: cifrar a senha no diretório|LAPS: encrypt the password in the directory|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada. A cifra exige nível funcional 2016.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored. Encryption requires the 2016 functional level.|A senha fica cifrada no diretório, e só o grupo autorizado consegue ler.|The password is encrypted in the directory, and only the authorized group can read it.||
18.9.26.4:w11,ms2022,ms2019|alto|registro||[{"aceitos":[4,5,6,7,8],"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","nome":"PasswordComplexity","op":"em","tipo":"REG_DWORD","valor":4}]|18.9 Sistema|18.9 System|LAPS: usar todos os tipos de caractere|LAPS: use every character type|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Como a senha é gerada pela máquina, pode ser aleatória de verdade, com todos os tipos de caractere.|Since the password is generated by the machine, it can be truly random, with every type of character.||
18.9.26.5:w11,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","limite":15,"nome":"PasswordLength","op":"min","tipo":"REG_DWORD","valor":15}]|18.9 Sistema|18.9 System|LAPS: senha com 15 caracteres ou mais|LAPS: password of 15 characters or more|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Ninguém precisa decorar esta senha, então não há motivo para ela ser curta.|No one needs to memorize this password, so there is no reason for it to be short.||
18.9.26.6:w11,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","limite":30,"nome":"PasswordAgeDays","op":"max","tipo":"REG_DWORD","valor":30}]|18.9 Sistema|18.9 System|LAPS: trocar a senha a cada 30 dias|LAPS: change the password every 30 days|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Uma senha local que troca todo mês perde valor logo depois de vazar.|A local password that changes every month loses its value soon after leaking.||
18.9.26.7:w11,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","limite":8,"nome":"PostAuthenticationResetDelay","op":"max","tipo":"REG_DWORD","valor":8}]|18.9 Sistema|18.9 System|LAPS: trocar a senha até 8 horas após o uso|LAPS: change the password within 8 hours of use|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Depois de usada, a senha já foi vista por alguém. A troca acontece em poucas horas.|Once used, the password has been seen by someone. The change happens within a few hours.||
18.9.26.8:w11,ms2022,ms2019|alto|registro||[{"aceitos":[3,5,11],"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS","nome":"PostAuthenticationActions","op":"em","tipo":"REG_DWORD","valor":3}]|18.9 Sistema|18.9 System|LAPS: encerrar a sessão ao trocar a senha|LAPS: end the session when the password changes|O Windows LAPS exige extensão do schema do AD e permissão na OU antes; sem isso a senha não é gravada.|Windows LAPS requires the AD schema extension and permission on the OU first; without that the password is not stored.|Além de trocar a senha, encerra a sessão aberta com ela, para ninguém continuar conectado.|Besides changing the password, ends the session opened with it, so no one stays connected.||
18.9.27.1:ms2012 18.9.28.2:ms2016 18.9.29.2:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"DontDisplayNetworkSelectionUI","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Esconder a escolha de rede na tela de logon|Hide the network picker on the logon screen|||Sem se identificar, ninguém deve trocar a rede em que a máquina está.|Without identifying themselves, no one should change the network the machine is on.||
18.9.27.1:w11|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"AllowCustomSSPsAPs","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Não carregar módulos estranhos no LSASS|Do not load foreign modules in LSASS|MFA, smart card e SSO de terceiros que se instalam no LSASS deixam de carregar.|Third-party MFA, smart card and SSO that install into LSASS stop loading.|Um módulo estranho dentro do LSASS recebe a senha de cada pessoa que entra.|A foreign module inside LSASS receives the password of everyone who signs in.||
18.9.27.2:ms2012 18.9.28.3:ms2016 18.9.29.3:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"DontEnumerateConnectedUsers","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Esconder quem está conectado na tela de logon|Hide who is signed in on the logon screen|||A tela de logon não mostra quem está conectado, o que daria nomes de conta a um estranho.|The logon screen does not show who is signed in, which would give account names to a stranger.||
18.9.27.2:w11|critico|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"RunAsPPL","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Proteger o LSASS com trava no firmware|Protect LSASS with a firmware lock|Plugins de autenticação e antivírus antigos deixam de carregar no LSASS. Grava trava UEFI: restaurar o registro não desfaz, só limpando a variável no firmware da máquina.|Old authentication plug-ins and antivirus stop loading in LSASS. Writes a UEFI lock: restoring the registry does not undo it, only clearing the variable in the machine firmware does.|O LSASS guarda as credenciais da máquina. Protegido, nem um administrador lê a memória dele com ferramentas comuns.|LSASS holds the machine's credentials. When protected, not even an administrator reads its memory with ordinary tools.||
18.9.27.3:ms2012 18.9.28.4:ms2016 18.9.29.4:w11,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"EnumerateLocalUsers","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Esconder contas locais na tela de logon|Hide local accounts on the logon screen|||As contas locais não aparecem na tela de logon, onde virariam lista de alvos.|Local accounts do not appear on the logon screen, where they would become a list of targets.||
18.9.27.4:ms2012 18.9.28.5:ms2016 18.9.29.5:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"DisableLockScreenAppNotifications","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Esconder notificações de apps na tela de bloqueio|Hide app notifications on the lock screen|||Mensagem, código de acesso e compromisso não devem aparecer com a tela bloqueada.|Messages, access codes and appointments should not appear while the screen is locked.||
18.9.27.5:ms2012 18.9.28.6:ms2016 18.9.29.6:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"BlockDomainPicturePassword","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Desligar o logon por senha com imagem|Turn off picture password logon|||Dá para decorar os gestos olhando de longe, e a marca do dedo na tela entrega o desenho.|The gestures can be memorized from a distance, and the finger marks on the screen give the drawing away.||
18.9.27.6:ms2012 18.9.28.7:ms2016 18.9.29.6:dc2019,ms2022,ms2019 18.9.29.7:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"AllowDomainPINLogon","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Desligar o PIN de conveniência|Turn off the convenience PIN|Quem usa PIN de conveniência volta a usar senha.|Whoever uses a convenience PIN goes back to the password.|O PIN de conveniência guarda a senha de um modo que dá para recuperar. O Windows Hello para Empresas é outra coisa e continua valendo.|The convenience PIN stores the password in a recoverable way. Windows Hello for Business is something else and still works.||
18.9.28.1:ms2016 18.9.29.1:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"BlockUserFromShowingAccountDetailsOnSignin","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Esconder dados da conta na tela de logon|Hide account details on the logon screen|||E-mail e nome na tela de logon são informação de graça para quem está por perto.|E-mail and name on the logon screen are free information for whoever is nearby.||
18.9.31.1.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Netlogon\\Parameters","nome":"BlockNetbiosDiscovery","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Não procurar o controlador por NetBIOS|Do not look for the controller over NetBIOS|A estação encontra o domínio só por DNS.|The workstation finds the domain only through DNS.|Achar o controlador por NetBIOS aceita resposta de qualquer um. O DNS do domínio é o caminho certo.|Finding the controller over NetBIOS accepts anyone's answer. The domain's DNS is the right path.||
18.9.32.6.1:ms2012 18.9.33.6.3:ms2016 18.9.35.6.3:dc2019,ms2022,ms2019 18.9.35.6.5:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51","nome":"DCSettingIndex","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Pedir senha ao voltar do repouso, na bateria|Ask for the password on wake, on battery|||Quem abre a tampa de um notebook perdido não deve cair na sessão da pessoa.|Whoever opens the lid of a lost laptop should not land in the person's session.||
18.9.32.6.2:ms2012 18.9.33.6.4:ms2016 18.9.35.6.4:dc2019,ms2022,ms2019 18.9.35.6.6:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Power\\PowerSettings\\0e796bdb-100d-47d6-a2d5-f7d2daa51f51","nome":"ACSettingIndex","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Pedir senha ao voltar do repouso, na tomada|Ask for the password on wake, plugged in|||Ao voltar do repouso, a máquina confirma que quem está ali é o dono da sessão.|On wake, the machine confirms that whoever is there owns the session.||
18.9.34.1:ms2012 18.9.35.1:ms2016 18.9.37.1:w11,dc2019,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\Software\\policies\\Microsoft\\Windows NT\\Terminal Services","nome":"fAllowUnsolicited","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Desligar a oferta de Assistência Remota|Turn off offered Remote Assistance|A Assistência Remota oferecida pelo suporte deixa de funcionar.|Remote Assistance offered by support stops working.|Alguém de fora poderia pedir para ver a tela sem que a pessoa tivesse chamado ajuda.|Someone from outside could ask to see the screen without the person having asked for help.||
18.9.34.2:ms2012 18.9.35.2:ms2016 18.9.37.2:w11,dc2019,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\Software\\policies\\Microsoft\\Windows NT\\Terminal Services","nome":"fAllowToGetHelp","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Desligar o pedido de Assistência Remota|Turn off requested Remote Assistance|O usuário deixa de poder pedir Assistência Remota.|Users can no longer request Remote Assistance.|O convite de ajuda vira um arquivo que abre a máquina a quem o tiver, bom material para golpe.|The help invitation becomes a file that opens the machine to whoever has it, good material for a scam.||
18.9.35.1:ms2012 18.9.36.1:ms2016 18.9.38.1:w11,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Rpc","nome":"EnableAuthEpResolution","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Autenticar o cliente no mapeador de RPC|Authenticate the client at the RPC mapper|Clientes RPC antigos podem falhar.|Old RPC clients may fail.|O cliente se identifica já na primeira consulta de RPC, sem trocar informação de forma anônima.|The client identifies itself on the very first RPC query, without exchanging information anonymously.||
18.9.35.6.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\f15576e8-98b7-4186-b944-eafa664402d9","nome":"DCSettingIndex","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Cortar a rede em repouso, na bateria|Cut the network during sleep, on battery|Notebook em espera fica sem rede.|A sleeping laptop has no network.|Parada e na bateria, a máquina não precisa continuar na rede, onde ninguém percebe um acesso.|Idle and on battery, the machine does not need to stay on the network, where no one notices an access.||
18.9.35.6.2:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Power\\PowerSettings\\f15576e8-98b7-4186-b944-eafa664402d9","nome":"ACSettingIndex","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Cortar a rede em repouso, na tomada|Cut the network during sleep, plugged in|Notebook em espera na tomada fica sem rede: acesso remoto e tarefa noturna de agente param.|A sleeping, plugged-in laptop has no network: remote access and nightly agent tasks stop.|Mesmo na tomada, uma máquina em repouso conectada pode ser alcançada sem ninguém por perto.|Even plugged in, a sleeping machine on the network can be reached with no one around.||
18.9.38.2:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Rpc","nome":"RestrictRemoteClients","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Recusar cliente RPC sem autenticação|Refuse RPC clients without authentication|Ferramentas de gestão que usam RPC sem autenticação param.|Management tools that use unauthenticated RPC stop.|Os serviços de RPC deixam de atender quem não se autenticou, por onde já entraram vermes de rede.|RPC services no longer serve whoever has not authenticated, a path network worms have already used.||
18.9.41.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\SAM","nome":"SamrChangeUserPasswordApiPolicy","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Barrar métodos antigos de troca de senha pela rede|Block old methods of changing passwords over the network|Ferramentas que trocam senha por RPC deixam de funcionar.|Tools that change passwords over RPC stop working.|Recusa os métodos antigos de troca de senha pela rede, que protegem a senha nova com cifra fraca.|Refuses the old methods of changing passwords over the network, which protect the new password with weak encryption.||
18.9.51.1.1:ms2016 18.9.53.1.1:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpClient","nome":"Enabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.9 Sistema|18.9 System|Acertar o relógio pela rede (cliente NTP)|Set the clock over the network (NTP client)|||Relógio certo mantém o Kerberos funcionando e permite comparar logs de máquinas diferentes.|A correct clock keeps Kerberos working and makes it possible to compare logs from different machines.||
18.9.51.1.2:ms2016 18.9.53.1.2:w11,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\W32Time\\TimeProviders\\NtpServer","nome":"Enabled","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Não servir a hora para outras máquinas (NTP)|Do not serve time to other machines (NTP)|||Servir a hora é papel do controlador. Uma máquina qualquer com o serviço ligado pode espalhar hora errada.|Serving time is the controller's role. Any machine with the service on can spread the wrong time.||
18.9.54:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Sudo","nome":"Enabled","op":"eq","tipo":"REG_DWORD","valor":0}]|18.9 Sistema|18.9 System|Desligar o comando sudo|Turn off the sudo command|O comando sudo do Windows deixa de funcionar para quem desenvolve.|The Windows sudo command stops working for developers.|O sudo facilita subir de privilégio na mesma janela, e um programa malicioso no terminal pode se aproveitar disso.|Sudo makes it easy to gain privileges in the same window, and a malicious program in the terminal can take advantage of that.||
18.10.4.2:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Appx","nome":"DisablePerUserUnsignedPackagesByDefault","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Barrar pacote sem assinatura por padrão|Block unsigned packages by default|Pacote MSIX sem assinatura deixa de instalar.|Unsigned MSIX packages can no longer be installed.|Um pacote sem assinatura não diz quem o fez. Só entra com autorização explícita.|An unsigned package does not say who made it. It only gets in with explicit authorization.||
18.10.4.3:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Appx","nome":"BlockNonAdminUserInstall","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Só administrador instala aplicativo empacotado|Only administrators install packaged apps|Usuário comum deixa de instalar aplicativo empacotado (MSIX).|Standard users can no longer install packaged apps (MSIX).|O usuário comum deixa de instalar aplicativos por conta própria, fora do controle de versões e de licença.|Standard users no longer install apps on their own, outside version and license control.||
18.10.5.1:ms2012 18.10.6.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"MSAOptional","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Tornar opcional a conta Microsoft nos aplicativos|Make the Microsoft account optional in apps|||A pessoa usa os aplicativos com a conta da empresa, sem precisar misturar uma conta pessoal.|People use the apps with the company account, without having to mix in a personal one.||
18.10.5.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppPrivacy","nome":"LetAppsActivateWithVoiceAboveLock","op":"eq","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|Impedir comando de voz com a tela bloqueada|Prevent voice commands while the screen is locked|||Com a tela bloqueada, qualquer pessoa por perto poderia dar ordens por voz.|With the screen locked, anyone nearby could give voice commands.||
18.10.7.1:ms2012 18.10.8.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Explorer","nome":"NoAutoplayfornonVolume","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não abrir câmera e celular sozinhos|Do not open cameras and phones automatically|||Câmera ou celular ligado à máquina não deve abrir programa sozinho.|A camera or phone connected to the machine should not open a program by itself.||
18.10.7.2:ms2012 18.10.8.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","nome":"NoAutorun","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Nunca executar comandos de AutoRun|Never run AutoRun commands|||O AutoRun executa o que o pen drive mandar. Muitos vírus se espalharam só com isso.|AutoRun executes whatever the USB stick says. Many viruses spread through that alone.||
18.10.7.3:ms2012 18.10.8.3:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","nome":"NoDriveTypeAutoRun","op":"eq","tipo":"REG_DWORD","valor":255}]|18.10 Componentes do Windows|18.10 Windows components|Desligar a Reprodução Automática em toda unidade|Turn off AutoPlay on every drive|||Nenhuma unidade abre conteúdo sozinha. Quem decide é a pessoa.|No drive opens content by itself. The person decides.||
18.10.9.1.1:w11,dc2019,ms2022,ms2019,ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Biometrics\\FacialFeatures","nome":"EnhancedAntiSpoofing","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Exigir proteção contra foto no reconhecimento facial|Require anti-photo protection in facial recognition|Câmera sem suporte deixa de servir para reconhecimento facial.|Unsupported cameras can no longer be used for facial recognition.|Exige a checagem que separa um rosto de verdade de uma foto.|Requires the check that tells a real face from a photo.||
18.10.13.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent","nome":"DisableConsumerAccountStateContent","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não buscar conteúdo de contas pessoais|Do not fetch content from personal accounts|||Evita que o Windows busque conteúdo ligado a contas pessoais para mostrar na máquina de trabalho.|Prevents Windows from fetching content tied to personal accounts to show on the work machine.||
18.10.13.2:ms2016 18.10.13.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent","nome":"DisableWindowsConsumerFeatures","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Desligar sugestões e apps de consumo da Microsoft|Turn off Microsoft suggestions and consumer apps|||Sem isto, o Windows instala jogos e sugestões que ninguém escolheu.|Without this, Windows installs games and suggestions no one chose.||
18.10.14.1:ms2012 18.10.15.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\CredUI","nome":"DisablePasswordReveal","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Esconder o botão de mostrar senha|Hide the show-password button|||O botão de mostrar a senha serve também a quem olha por cima do ombro.|The show-password button also serves whoever looks over the shoulder.||
18.10.14.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"aceitos":[1,2],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Connect","nome":"RequirePinForPairing","op":"em","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Exigir PIN para parear a projeção|Require a PIN to pair projection|||Projetar para um aparelho sem PIN permite mandar a tela para o lugar errado.|Projecting to a device without a PIN can send the screen to the wrong place.||
18.10.14.2:ms2012 18.10.15.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\CredUI","nome":"EnumerateAdministrators","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não listar administradores ao pedir elevação|Do not list administrators when asking for elevation|||O pedido de elevação não lista os administradores. Quem precisa sabe o nome da conta.|The elevation prompt does not list the administrators. Whoever needs it knows the account name.||
18.10.15.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"NoLocalPasswordResetQuestions","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Proibir perguntas de segurança em conta local|Forbid security questions on local accounts|||Nome do primeiro bicho de estimação se acha em rede social. É uma segunda senha, bem mais fraca.|The name of a first pet can be found on social media. It is a second password, and a much weaker one.||
18.10.16.1:ms2016|baixo|registro||[{"aceitos":[0,1],"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\DataCollection","nome":"AllowTelemetry","op":"em","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Mandar só o diagnóstico necessário|Send only required diagnostic data|||Relatório de erro pode levar pedaços de memória e nomes de arquivo. Vai só o mínimo necessário.|Error reports may carry pieces of memory and file names. Only the necessary minimum goes out.||
18.10.16.1:w11,dc2019,ms2022,ms2019|baixo|registro||[{"aceitos":[0,1],"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\DataCollection","nome":"AllowTelemetry","op":"em","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Mandar só o diagnóstico necessário|Send only required diagnostic data|||Relatório de erro pode levar pedaços de memória e nomes de arquivo. Vai só o mínimo necessário.|Error reports may carry pieces of memory and file names. Only the necessary minimum goes out.||
18.10.16.3:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection","nome":"DisableOneSettingsDownloads","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não baixar configuração do OneSettings|Do not download OneSettings configuration|||A Microsoft pode mudar ajustes do Windows por esse serviço. Num servidor, quem muda configuração é você.|Microsoft can change Windows settings through this service. On a server, you are the one who changes settings.||
18.10.16.3:w11,dc2019,ms2022,ms2019 18.10.16.4:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection","nome":"DoNotShowFeedbackNotifications","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não pedir opinião sobre o Windows|Do not ask for feedback about Windows|||Pedidos de opinião distraem e podem levar a pessoa a escrever informação interna para fora.|Feedback requests distract and may lead people to write internal information to the outside.||
18.10.16.5:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection","nome":"EnableOneSettingsAuditing","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Registrar o uso do OneSettings|Log the use of OneSettings|||O log mostra quando o Windows tentou buscar ajustes na Microsoft, o que ajuda a explicar uma mudança.|The log shows when Windows tried to fetch settings from Microsoft, which helps explain a change.||
18.10.16.6:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection","nome":"LimitDiagnosticLogCollection","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não mandar logs de diagnóstico extras|Do not send extra diagnostic logs|||Log de diagnóstico leva nome de usuário, caminho e programa instalado. Não precisa sair da empresa.|Diagnostic logs carry user names, paths and installed programs. They do not need to leave the company.||
18.10.16.7:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection","nome":"LimitDumpCollection","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não mandar cópia de memória à Microsoft|Do not send memory dumps to Microsoft|||A cópia de memória de um erro pode conter senha, chave e dado de cliente que estavam em uso.|The memory dump of an error may contain passwords, keys and customer data that were in use.||
18.10.17.1:w11|medio|registro||[{"aceitos":[0,1,2,99,100],"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\DeliveryOptimization","nome":"DODownloadMode","op":"em","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não trocar atualizações com PCs da internet|Do not exchange updates with PCs on the internet|Muda de onde a máquina baixa as atualizações.|Changes where the machine downloads updates from.|A máquina não deve trocar pedaços de atualização com computadores desconhecidos da internet.|The machine should not exchange pieces of updates with unknown computers on the internet.||
18.10.18.2:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller","nome":"EnableExperimentalFeatures","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|winget: desligar recursos em teste|winget: turn off experimental features|||Recurso em teste do winget muda sem aviso e ainda não passou por uso amplo.|A winget feature under test changes without notice and has not been widely used yet.||
18.10.18.3:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller","nome":"EnableHashOverride","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|winget: não ignorar o hash do instalador|winget: do not ignore the installer hash|||O hash prova que o instalador é o que foi publicado. Ignorar a conferência aceita um arquivo trocado.|The hash proves the installer is the one that was published. Skipping the check accepts a swapped file.||
18.10.18.4:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller","nome":"EnableLocalArchiveMalwareScanOverride","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|winget: não pular a busca de vírus em pacote local|winget: do not skip the malware scan on local packages|||Pacote vindo de arquivo local passa pela busca de vírus, sem opção de pular.|Packages from a local file go through the malware scan, with no option to skip.||
18.10.18.5:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller","nome":"EnableBypassCertificatePinningForMicrosoftStore","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|winget: conferir o certificado da loja|winget: check the store certificate|||A conferência do certificado da loja evita baixar programa de um servidor que finge ser ela.|Checking the store certificate avoids downloading programs from a server pretending to be the store.||
18.10.18.6:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\AppInstaller","nome":"EnableMSAppInstallerProtocol","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|winget: desligar instalação por link (ms-appinstaller)|winget: turn off installation by link (ms-appinstaller)|Links ms-appinstaller deixam de instalar aplicativos.|ms-appinstaller links no longer install apps.|Um link em página ou e-mail abria direto o instalador. O recurso foi muito usado em golpes.|A link on a page or e-mail opened the installer directly. The feature was widely used in scams.||
18.10.24.1:ms2012|medio|registro||[{"chave":"HKLM\\SYSTEM\\CurrentControlSet\\services\\EMET_Service","nome":"Start","op":"eq","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|EMET: ter o programa instalado|EMET: have the program installed|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|O Server 2012 R2 não tem as proteções contra exploração que vieram depois. O EMET era o jeito de acrescentar.|Server 2012 R2 lacks the exploit protections that came later. EMET was the way to add them.|A Microsoft encerrou o EMET em 2018. Só instale se você já guarda o instalador; senão, registre a exceção e planeje a troca do servidor.|Microsoft discontinued EMET in 2018. Install it only if you already keep the installer; otherwise, record the exception and plan to replace the server.
18.10.24.2:ms2012|medio|manual||[]|18.10 Componentes do Windows|18.10 Windows components|EMET: ação padrão ao detectar um ataque|EMET: default action when an attack is detected|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Define o que o EMET faz quando vê uma exploração: parar o programa, em vez de só anotar.|Defines what EMET does when it sees an exploit: stop the program, instead of just noting it down.|Com o EMET instalado, veja na GPO dele (EMET.admx) se a ação padrão está habilitada.|With EMET installed, check in its GPO (EMET.admx) whether the default action is enabled.
18.10.24.3:ms2012|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\EMET\\Defaults","nome":"*\\Internet Explorer\\iexplore.exe","op":"eq","tipo":"REG_SZ","valor":"+EAF+ eaf_modules:mshtml.dll;flash*.ocx;jscript*.dll;vbscript.dll;vgx.dll +ASR asr_modules:npjpi*.dll;jp2iexp.dll;vgx.dll;msxml4*.dll;wshom.ocx;scrrun.dll;vbscript.dll asr_zones:1;2"}]|18.10 Componentes do Windows|18.10 Windows components|EMET: proteger o Internet Explorer|EMET: protect Internet Explorer|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|O Internet Explorer abre conteúdo de fora e não recebe mais melhorias de segurança. Precisa de proteção extra.|Internet Explorer opens outside content and no longer gets security improvements. It needs extra protection.||
18.10.24.4:ms2012|medio|manual||[]|18.10 Componentes do Windows|18.10 Windows components|EMET: proteger os programas mais usados|EMET: protect the most used programs|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Leitor de PDF, Java e navegadores são os alvos mais comuns de quem explora falha em programa.|PDF readers, Java and browsers are the most common targets of whoever exploits program flaws.|Com o EMET instalado, veja na GPO dele (EMET.admx) se a proteção dos programas populares está habilitada.|With EMET installed, check in its GPO (EMET.admx) whether protection for popular programs is enabled.
18.10.24.5:ms2012|medio|manual||[]|18.10 Componentes do Windows|18.10 Windows components|EMET: proteger os programas recomendados|EMET: protect the recommended programs|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Estende a proteção ao Office e ao WordPad, que abrem documento vindo de fora.|Extends protection to Office and WordPad, which open documents from outside.|Com o EMET instalado, veja na GPO dele (EMET.admx) se a proteção dos programas recomendados está habilitada.|With EMET installed, check in its GPO (EMET.admx) whether protection for recommended programs is enabled.
18.10.24.6:ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\EMET\\SysSettings","nome":"ASLR","op":"eq","tipo":"REG_DWORD","valor":3}]|18.10 Componentes do Windows|18.10 Windows components|EMET: embaralhar endereços de memória (ASLR)|EMET: shuffle memory addresses (ASLR)|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Quem explora uma falha precisa saber onde as coisas estão na memória. O ASLR muda isso a cada execução.|Whoever exploits a flaw needs to know where things are in memory. ASLR changes that on every run.||
18.10.24.7:ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\EMET\\SysSettings","nome":"DEP","op":"eq","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|EMET: não executar código em área de dados (DEP)|EMET: do not run code in data areas (DEP)|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Impede que um dado enviado pelo atacante seja executado como se fosse programa.|Prevents data sent by the attacker from being run as if it were a program.||
18.10.24.8:ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\EMET\\SysSettings","nome":"SEHOP","op":"eq","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|EMET: proteger o tratamento de erros (SEHOP)|EMET: protect error handling (SEHOP)|Só tem efeito com o EMET instalado; aí, programa antigo pode fechar sozinho.|Only takes effect with EMET installed; then, old programs may close by themselves.|Barra um truque antigo que desvia o programa quando ele tenta tratar um erro.|Blocks an old trick that hijacks the program when it tries to handle an error.||
18.10.26.1.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Application","nome":"Retention","op":"eq","tipo":"REG_SZ","valor":"0"}]|18.10 Componentes do Windows|18.10 Windows components|Log de aplicativos: continuar gravando quando cheio|Application log: keep writing when full|||Com o log cheio, os registros novos continuam entrando. Perder o agora é pior do que perder o antigo.|With the log full, new records keep coming in. Losing the present is worse than losing the past.||
18.10.26.1.2:dc2019,ms2022|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Application","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":196608}]|18.10 Componentes do Windows|18.10 Windows components|Log de aplicativos: 32 MB ou mais|Application log: 32 MB or more|||Mais espaço guarda mais dias de história dos programas, útil quando o problema só é notado depois.|More space keeps more days of program history, useful when a problem is only noticed later.||
18.10.26.1.2:w11,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Application","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":32768}]|18.10 Componentes do Windows|18.10 Windows components|Log de aplicativos: 32 MB ou mais|Application log: 32 MB or more|||Mais espaço guarda mais dias de história dos programas, útil quando o problema só é notado depois.|More space keeps more days of program history, useful when a problem is only noticed later.||
18.10.26.2.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Security","nome":"Retention","op":"eq","tipo":"REG_SZ","valor":"0"}]|18.10 Componentes do Windows|18.10 Windows components|Log de segurança: continuar gravando quando cheio|Security log: keep writing when full|||O log de segurança não pode parar de gravar por falta de espaço, bem na hora de um ataque.|The security log cannot stop recording for lack of space right at the time of an attack.||
18.10.26.2.2|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Security","limite":196608,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":196608}]|18.10 Componentes do Windows|18.10 Windows components|Log de segurança: 192 MB ou mais|Security log: 192 MB or more|||É o log que mais cresce. Pequeno, guarda só algumas horas e não serve para investigar.|This is the log that grows the most. When small, it keeps only a few hours and is no use for investigation.||
18.10.26.3.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Setup","nome":"Retention","op":"eq","tipo":"REG_SZ","valor":"0"}]|18.10 Componentes do Windows|18.10 Windows components|Log de instalação: continuar gravando quando cheio|Setup log: keep writing when full|||Mantém a gravação dos registros de instalação mesmo com o arquivo cheio.|Keeps recording installation events even with the file full.||
18.10.26.3.2:dc2019,ms2022|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Setup","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":196608}]|18.10 Componentes do Windows|18.10 Windows components|Log de instalação: 32 MB ou mais|Setup log: 32 MB or more|||Guarda por mais tempo o que foi instalado e quando.|Keeps what was installed, and when, for longer.||
18.10.26.3.2:w11,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Setup","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":32768}]|18.10 Componentes do Windows|18.10 Windows components|Log de instalação: 32 MB ou mais|Setup log: 32 MB or more|||Guarda por mais tempo o que foi instalado e quando.|Keeps what was installed, and when, for longer.||
18.10.26.4.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\System","nome":"Retention","op":"eq","tipo":"REG_SZ","valor":"0"}]|18.10 Componentes do Windows|18.10 Windows components|Log do sistema: continuar gravando quando cheio|System log: keep writing when full|||Os eventos do sistema seguem sendo gravados, com os mais antigos dando lugar aos novos.|System events keep being recorded, with the oldest giving way to the new ones.||
18.10.26.4.2:dc2019,ms2022|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\System","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":196608}]|18.10 Componentes do Windows|18.10 Windows components|Log do sistema: 32 MB ou mais|System log: 32 MB or more|||Serviço criado e queda da máquina ficam aqui. Vale manter semanas, não horas.|Created services and machine crashes are here. Worth keeping weeks, not hours.||
18.10.26.4.2:w11,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\System","limite":32768,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":32768}]|18.10 Componentes do Windows|18.10 Windows components|Log do sistema: 32 MB ou mais|System log: 32 MB or more|||Serviço criado e queda da máquina ficam aqui. Vale manter semanas, não horas.|Created services and machine crashes are here. Worth keeping weeks, not hours.||
18.10.29.2:ms2012 18.10.29.3:dc2019,ms2022,ms2019,ms2016 18.10.29.4:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Explorer","nome":"NoDataExecutionPrevention","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Manter a DEP ligada no Explorer|Keep DEP on in Explorer|||Impede que o Explorer execute código em área de memória feita só para dados.|Prevents Explorer from running code in a memory area meant only for data.||
18.10.29.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Explorer","nome":"DisableMotWOnInsecurePathCopy","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Manter a marca de arquivo vindo de fora|Keep the mark on files that came from outside|||A marca de arquivo vindo de fora faz o Office e o SmartScreen terem cuidado. Copiar pela rede não deve apagá-la.|The mark on files from outside makes Office and SmartScreen careful. Copying over the network should not erase it.||
18.10.29.3:ms2012 18.10.29.4:dc2019,ms2022,ms2019,ms2016 18.10.29.5:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Explorer","nome":"NoHeapTerminationOnCorruption","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Fechar o Explorer se a memória se corromper|Close Explorer if its memory is corrupted|||Se a memória do Explorer se corrompe, é melhor fechar do que seguir e dar chance a um ataque.|If Explorer's memory is corrupted, it is better to close than to go on and give an attack a chance.||
18.10.29.4:ms2012 18.10.29.5:dc2019,ms2022,ms2019,ms2016 18.10.29.6:w11|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","nome":"PreXPSP2ShellProtocolBehavior","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Manter o modo protegido dos links do Explorer|Keep protected mode for Explorer links|||Links especiais só abrem pastas conhecidas, e não um programa qualquer.|Special links only open known folders, not just any program.||
18.10.41.1:w11,dc2019,ms2022,ms2019 18.10.42.1:ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\MicrosoftAccount","nome":"DisableUserAuth","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Bloquear conta Microsoft pessoal|Block personal Microsoft accounts|Aplicativos deixam de entrar com conta pessoal Microsoft.|Apps no longer sign in with a personal Microsoft account.|Contas pessoais Microsoft ficam fora dos aplicativos, e com elas a cópia de dados para nuvens particulares.|Personal Microsoft accounts stay out of the apps, and with them the copying of data to private clouds.||
18.10.43.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"AuditApplicationGuard","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: registrar eventos|Application Guard: log events|||Registra o que ocorre no navegador isolado, onde os sites suspeitos são abertos.|Records what happens in the isolated browser, where suspicious sites are opened.||
18.10.43.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"AllowCameraMicrophoneRedirection","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: sem câmera nem microfone|Application Guard: no camera or microphone|||Um site suspeito aberto no ambiente isolado não deve enxergar nem ouvir a pessoa.|A suspicious site opened in the isolated environment should not see or hear the person.||
18.10.43.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"AllowPersistence","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: apagar os dados no fim|Application Guard: delete data at the end|||Tudo o que o site deixou é apagado no fim. Guardar dados manteria também o que veio de ruim.|Everything the site left is deleted at the end. Keeping data would also keep the bad things that came along.||
18.10.43.4:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"SaveFilesToHost","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: não gravar arquivos na máquina|Application Guard: do not save files to the machine|||Um arquivo baixado no ambiente isolado perderia o sentido do isolamento se fosse gravado na máquina.|Saving a file downloaded in the isolated environment to the machine would defeat the purpose of isolation.||
18.10.43.4.1:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Features","nome":"PassiveRemediation","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: agir mesmo com outro antivírus|Defender: act even with another antivirus|||O Defender para Endpoint pode parar uma ameaça que o antivírus principal deixou passar.|Defender for Endpoint can stop a threat the main antivirus let through.||
18.10.43.5:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"AppHVSIClipboardSettings","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: copiar só do isolado para a máquina|Application Guard: copy only from the isolated side to the machine|||Dá para copiar do ambiente isolado para a máquina, mas não o contrário. Assim um site suspeito não lê o que a pessoa copiou.|Copying works from the isolated environment to the machine, but not the other way. So a suspicious site does not read what the person copied.||
18.10.43.5.1:ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Spynet","nome":"LocalSettingOverrideSpynetReporting","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: fixar o envio de amostras pela política|Defender: fix sample submission through the policy|||O que vai para a nuvem da Microsoft é decisão da empresa, não de quem está logado no servidor.|What goes to Microsoft's cloud is the company's decision, not that of whoever is signed in to the server.||
18.10.43.6:w11|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\AppHVSI","nome":"AllowAppHVSI_ProviderSet","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Application Guard: ligado|Application Guard: on|O Application Guard foi descontinuado no Windows 11; ligar em máquina sem o recurso não traz ganho. Pode exigir reinício e abrir sites em contêiner.|Application Guard was discontinued in Windows 11; turning it on where the feature is missing brings no gain. It may require a restart and open sites in a container.|Abre site não confiável dentro de uma máquina virtual pequena, separada dos arquivos da pessoa.|Opens untrusted sites inside a small virtual machine, separate from the person's files.||
18.10.43.6.1.1:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR","nome":"ExploitGuard_ASR_Rules","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: ligar as regras de redução de ataque|Defender: turn on the attack surface reduction rules|Com o Defender ativo, bloqueia script ofuscado e acesso ao LSASS: instalador, agente e rotina de administração podem parar.|With Defender active, blocks obfuscated scripts and access to LSASS: installers, agents and administration routines may stop.|São regras contra truques que quase só o atacante usa. Este item liga o conjunto; o próximo diz quais.|These are rules against tricks that almost only attackers use. This item turns the set on; the next one says which.||
18.10.43.6.1.2:ms2016,ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"26190899-1602-49e8-8b27-eb1d0a1ce869","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"3b576869-a4ec-4529-8536-b80a7769e899","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"56a863a9-875e-4185-98a7-b882c64b5ce5","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"5beb7efe-fd9a-4556-801d-275e5ffc04cc","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550","op":"eq","tipo":"REG_SZ","valor":"1"},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\ASR\\Rules","nome":"d4f940ab-401b-4efc-aadc-ad5f3c50688a","op":"eq","tipo":"REG_SZ","valor":"1"}]|18.10 Componentes do Windows|18.10 Windows components|Defender: bloquear dez comportamentos de ataque|Defender: block ten attack behaviors|Com o Defender ativo, bloqueia script ofuscado e acesso ao LSASS: instalador, agente e rotina de administração podem parar.|With Defender active, blocks obfuscated scripts and access to LSASS: installers, agents and administration routines may stop.|Office abrindo outro programa, script ofuscado, leitura de senha no LSASS e execução a partir de USB são passos comuns de invasão.|Office opening another program, obfuscated scripts, password reads from LSASS and running from USB are common intrusion steps.||
18.10.43.6.3.1:ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Windows Defender Exploit Guard\\Network Protection","nome":"EnableNetworkProtection","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: bloquear endereço perigoso na rede|Defender: block dangerous addresses on the network|Com o Defender ativo, site ou endereço com má reputação é bloqueado em qualquer programa.|With Defender active, sites or addresses with a bad reputation are blocked in any program.|Vale para qualquer programa, não só o navegador. Corta a conversa do malware com quem o controla.|Applies to any program, not just the browser. It cuts the conversation between malware and whoever controls it.||
18.10.43.7.1:ms2016|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows Defender\\MpEngine","nome":"EnableFileHashComputation","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: calcular a impressão digital dos arquivos|Defender: compute file fingerprints|||Com o hash de cada programa, fica fácil procurar o mesmo arquivo malicioso nas outras máquinas.|With the hash of each program, it is easy to look for the same malicious file on other machines.||
18.10.43.10.1:ms2012 18.10.43.10.2:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection","nome":"DisableIOAVProtection","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: verificar o que é baixado|Defender: scan what is downloaded|||O arquivo é olhado na chegada, antes que alguém abra.|The file is checked on arrival, before anyone opens it.||
18.10.43.10.1:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection","nome":"OobeEnableRtpAndSigUpdate","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: proteger já na primeira inicialização|Defender: protect from the very first startup|||Servidor recém-instalado fica na rede antes de alguém entrar nele. A proteção não pode esperar por isso.|A newly installed server is on the network before anyone signs in to it. Protection cannot wait for that.||
18.10.43.10.2:ms2012 18.10.43.10.3:ms2016|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection","nome":"DisableRealtimeMonitoring","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: manter a proteção em tempo real|Defender: keep real-time protection|Se o servidor usa outro antivírus, o Defender volta a ligar junto com ele: consumo de CPU e conflito.|If the server uses another antivirus, Defender turns on again alongside it: CPU usage and conflicts.|Sem ela, o antivírus só acha a ameaça na próxima verificação, quando já rodou.|Without it, the antivirus only finds the threat at the next scan, when it has already run.||
18.10.43.10.3:ms2012 18.10.43.10.4:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection","nome":"DisableBehaviorMonitoring","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: vigiar o comportamento dos programas|Defender: watch program behavior|||Ameaça nova não está em nenhuma lista. O que a entrega é o que ela faz.|A new threat is on no list. What gives it away is what it does.||
18.10.43.10.4:ms2012 18.10.43.10.5:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Real-Time Protection","nome":"DisableScriptScanning","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: verificar scripts|Defender: scan scripts|||Boa parte dos ataques roda em script, direto na memória, sem gravar um programa no disco.|Many attacks run as scripts, straight in memory, without writing a program to disk.||
18.10.43.11.1.1.2:ms2016|baixo|registro||[{"aceitos":[1,2],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Remediation\\Behavioral Network Blocks\\Brute Force Protection","nome":"BruteForceProtectionConfiguredState","op":"em","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|Defender: vigiar tentativa de senha em série|Defender: watch for password guessing|||Muitos erros seguidos vindos do mesmo lugar são alguém adivinhando senha. Aqui isso fica registrado.|Many errors in a row from the same place are someone guessing passwords. Here that is recorded.||
18.10.43.13.1:ms2012 18.10.43.13.3:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Scan","nome":"DisableRemovableDriveScanning","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: verificar pendrive e disco externo|Defender: scan USB sticks and external drives|||Mídia removível passa por computadores que ninguém controla antes de chegar ao servidor.|Removable media passes through computers no one controls before reaching the server.||
18.10.43.13.1:ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Scan","nome":"QuickScanIncludeExclusions","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: olhar as exclusões na verificação rápida|Defender: look at exclusions in the quick scan|Pastas que você excluiu do antivírus (banco de dados, por exemplo) entram na verificação rápida.|Folders you excluded from the antivirus (databases, for example) are included in the quick scan.|Pasta excluída é esconderijo conhecido. A verificação rápida passa por ela de vez em quando.|An excluded folder is a known hiding place. The quick scan goes through it from time to time.||
18.10.43.13.2:ms2012 18.10.43.13.5:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Scan","nome":"DisableEmailScanning","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: verificar arquivos de e-mail|Defender: scan e-mail files|||Abre as caixas guardadas em disco e olha os anexos, por onde muita coisa entra.|Opens mailboxes stored on disk and looks at the attachments, through which a lot comes in.||
18.10.43.13.2:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Scan","nome":"DisablePackedExeScanning","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: abrir programa compactado|Defender: open packed programs|||Compactar o executável é um jeito antigo de esconder o que ele tem dentro.|Packing the executable is an old way of hiding what is inside it.||
18.10.43.13.4:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Scan","nome":"DaysUntilAggressiveCatchupQuickScan","op":"eq","tipo":"REG_DWORD","valor":7}]|18.10 Componentes do Windows|18.10 Windows components|Defender: não passar de 7 dias sem verificar|Defender: do not go more than 7 days without a scan|||Servidor desligado ou ocupado na hora marcada perde a verificação. Assim ela é refeita.|A server that is off or busy at the scheduled time misses the scan. This way it is done again.||
18.10.43.16:ms2012|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender","nome":"DisableAntiSpyware","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Defender: não deixar desligado por política|Defender: do not leave it turned off by policy|Se o servidor usa outro antivírus, o Defender volta a ligar junto com ele: consumo de CPU e conflito.|If the server uses another antivirus, Defender turns on again alongside it: CPU usage and conflicts.|Sem outro antivírus, o servidor fica sem proteção nenhuma. É também o primeiro ajuste que muitos ataques fazem.|Without another antivirus, the server is left with no protection at all. It is also the first setting many attacks change.||
18.10.43.16:ms2016|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender","nome":"PUAProtection","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: bloquear programa indesejado|Defender: block unwanted programs|Com o Defender ativo, ferramenta gratuita de administração pode ser tratada como indesejada.|With Defender active, free administration tools may be treated as unwanted.|Barra de anúncio, minerador e instalador que traz carona não são vírus, mas abrem caminho para um.|Ad toolbars, miners and bundled installers are not viruses, but they open the way for one.||
18.10.43.17:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender","nome":"HideExclusionsFromLocalUsers","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Defender: esconder a lista de exclusões|Defender: hide the exclusion list|||Quem lê a lista sabe em que pasta pôr um arquivo malicioso sem o antivírus olhar.|Whoever reads the list knows in which folder to put a malicious file without the antivirus looking.||
18.10.51.1:ms2016,ms2012|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\OneDrive","nome":"DisableFileSyncNGSC","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não sincronizar arquivos com o OneDrive|Do not sync files with OneDrive|O OneDrive para de sincronizar nesta máquina.|OneDrive stops syncing on this machine.|A sincronização leva arquivo do servidor para a nuvem de quem está logado, sem passar por controle nenhum.|Syncing takes files from the server to the cloud of whoever is signed in, with no control at all.||
18.10.51.2:ms2012|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OneDrive","nome":"DisableFileSync","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não sincronizar com o OneDrive antigo|Do not sync with the old OneDrive|O OneDrive antigo para de sincronizar nesta máquina.|The old OneDrive stops syncing on this machine.|É a mesma saída de dados, pelo cliente que vinha no Windows 8.1 e no Server 2012 R2.|It is the same data leak, through the client that came with Windows 8.1 and Server 2012 R2.||
18.10.57.2.2:dc2019,ms2022,ms2019,ms2016,ms2012 18.10.57.2.3:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"DisablePasswordSaving","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: não salvar senha no cliente|RDP: do not save passwords in the client|O cliente RDP deixa de salvar senhas.|The RDP client no longer saves passwords.|Senha salva no cliente de Área de Trabalho Remota abre o servidor para quem usar aquela sessão.|A password saved in the Remote Desktop client opens the server to whoever uses that session.||
18.10.57.3.3.2:dc2019,ms2019,ms2016,ms2012 18.10.57.3.3.3:w11,ms2022|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"fDisableCdm","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: não mostrar os discos locais na sessão|RDP: do not show local drives in the session|Discos locais deixam de aparecer na sessão RDP.|Local drives no longer show up in the RDP session.|Com os discos locais visíveis na sessão remota, um servidor infectado alcança os arquivos da pessoa, e o contrário também.|With local drives visible in the remote session, an infected server reaches the person's files, and the other way around too.||
18.10.57.3.9.1|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"fPromptForPassword","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: sempre pedir a senha|RDP: always ask for the password|O RDP pede a senha mesmo quando ela está salva.|RDP asks for the password even when it is saved.|Mesmo com a senha guardada no arquivo de conexão, o servidor pede de novo a quem está ali.|Even with the password saved in the connection file, the server asks whoever is there for it again.||
18.10.57.3.9.2|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"fEncryptRPCTraffic","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: exigir RPC cifrado|RDP: require encrypted RPC|Cliente RDP antigo pode não conectar.|Old RDP clients may not connect.|As chamadas internas da Área de Trabalho Remota só são aceitas cifradas.|Remote Desktop's internal calls are only accepted encrypted.||
18.10.57.3.9.3|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"SecurityLayer","op":"eq","tipo":"REG_DWORD","valor":2}]|18.10 Componentes do Windows|18.10 Windows components|RDP: exigir TLS|RDP: require TLS|Cliente RDP sem TLS deixa de conectar.|RDP clients without TLS stop connecting.|Com TLS, o cliente confere a identidade do servidor. O modo antigo aceita alguém no meio do caminho.|With TLS, the client checks the server's identity. The old mode accepts someone in the middle.||
18.10.57.3.9.4|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"UserAuthentication","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: autenticar antes de abrir a sessão (NLA)|RDP: authenticate before opening the session (NLA)|Cliente RDP sem NLA deixa de conectar.|RDP clients without NLA stop connecting.|A pessoa se identifica antes de o servidor abrir uma sessão. Falhas como a BlueKeep dependiam de chegar sem isso.|The person identifies themselves before the server opens a session. Flaws such as BlueKeep depended on getting there without that.||
18.10.57.3.9.5|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"MinEncryptionLevel","op":"eq","tipo":"REG_DWORD","valor":3}]|18.10 Componentes do Windows|18.10 Windows components|RDP: exigir cifra alta|RDP: require high encryption|Cliente RDP antigo pode não conectar.|Old RDP clients may not connect.|Garante cifra de 128 bits nos dois sentidos da conexão remota.|Ensures 128-bit encryption in both directions of the remote connection.||
18.10.57.3.10.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","limite":900000,"nome":"MaxIdleTime","op":"max","tipo":"REG_DWORD","valor":900000}]|18.10 Componentes do Windows|18.10 Windows components|RDP: encerrar sessão parada há 15 minutos|RDP: end sessions idle for 15 minutes|Sessão RDP parada por 15 minutos é desconectada.|RDP sessions idle for 15 minutes are disconnected.|Uma sessão remota esquecida segura memória e fica disponível para quem tomar a conta.|A forgotten remote session holds memory and stays available to whoever takes over the account.||
18.10.57.3.11.1|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"DeleteTempDirsOnExit","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: apagar temporários ao sair|RDP: delete temporary files on exit|||Os temporários da sessão remota podem ter dado sensível e devem sumir quando ela acaba.|Temporary files from the remote session may hold sensitive data and should disappear when it ends.||
18.10.57.3.11.2:dc2019,ms2022,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows NT\\Terminal Services","nome":"PerSessionTempDir","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|RDP: pasta temporária separada por sessão|RDP: separate temporary folder per session|||Cada sessão tem a própria pasta temporária, e uma pessoa não vê os arquivos da outra.|Each session has its own temporary folder, and one person does not see another's files.||
18.10.58.1|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Feeds","nome":"DisableEnclosureDownload","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não baixar anexos de feeds|Do not download attachments from feeds|||Um feed pode trazer anexo malicioso, baixado sem que a pessoa peça.|A feed may bring a malicious attachment, downloaded without the person asking.||
18.10.58.2:dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Feeds","nome":"AllowBasicAuthInClear","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não mandar senha de feed por HTTP|Do not send feed passwords over HTTP|||Um feed que pede senha por HTTP a faria passar aberta pela rede.|A feed that asks for a password over HTTP would send it in the clear over the network.||
18.10.59.2:ms2012 18.10.59.3:dc2019,ms2022,ms2019,ms2016 18.10.59.5:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search","nome":"AllowIndexingEncryptedStoresOrItems","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não indexar arquivos cifrados|Do not index encrypted files|||O índice guardaria trechos abertos de arquivos que alguém fez questão de cifrar.|The index would keep readable excerpts of files someone took care to encrypt.||
18.10.59.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search","nome":"AllowCortana","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Desligar a Cortana|Turn off Cortana|||O assistente manda buscas e fala para fora da empresa.|The assistant sends searches and speech outside the company.||
18.10.59.4:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search","nome":"AllowCortanaAboveLock","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Desligar a Cortana na tela de bloqueio|Turn off Cortana on the lock screen|||Com a tela bloqueada, ninguém deve conseguir falar com a máquina e receber resposta.|With the screen locked, no one should be able to talk to the machine and get an answer.||
18.10.59.6:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Search","nome":"AllowSearchToUseLocation","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não usar a localização na busca|Do not use location in search|||A busca não precisa saber onde a pessoa está.|Search does not need to know where the person is.||
18.10.66.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsStore","nome":"AutoDownload","op":"eq","tipo":"REG_DWORD","valor":4}]|18.10 Componentes do Windows|18.10 Windows components|Atualizar sozinho os apps da loja|Update store apps automatically|||Aplicativos da loja também têm falhas. Com a atualização automática, a correção chega sozinha.|Store apps have flaws too. With automatic updates, the fix arrives by itself.||
18.10.66.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsStore","nome":"DisableOSUpgrade","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não oferecer versão nova do Windows pela loja|Do not offer a new Windows version through the store|||Trocar de versão do Windows é decisão de projeto, não um clique num convite da loja.|Changing the Windows version is a project decision, not a click on a store invitation.||
18.10.73.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI","nome":"AllowRecallEnablement","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Desligar o Recall|Turn off Recall|||O Recall tira retratos da tela o tempo todo, e neles ficam senhas, conversas e documentos.|Recall takes pictures of the screen all the time, and passwords, conversations and documents end up in them.||
18.10.76.2.1:ms2016,ms2012 18.10.77.2.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System","nome":"ShellSmartScreenLevel","op":"eq","tipo":"REG_SZ","valor":"Block"},{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\System","nome":"EnableSmartScreen","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: bloquear programa desconhecido|SmartScreen: block unknown programs|Programa interno sem assinatura é bloqueado, sem opção de ignorar.|Unsigned in-house programs are blocked, with no option to ignore.|Programa baixado e desconhecido é barrado sem a opção de executar mesmo assim.|Downloaded, unknown programs are blocked with no option to run them anyway.||
18.10.77.1.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components","nome":"CaptureThreatWindow","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: coletar dados de site suspeito|SmartScreen: collect data on suspicious sites|||Ao ver uma senha digitada em site suspeito, o SmartScreen junta dados que ajudam a identificar o golpe.|On seeing a password typed on a suspicious site, SmartScreen gathers data that helps identify the scam.||
18.10.77.1.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components","nome":"NotifyMalicious","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: avisar sobre site falso|SmartScreen: warn about fake sites|||A pessoa é avisada na hora em que digita a senha do trabalho num site falso.|The person is warned the moment they type the work password on a fake site.||
18.10.77.1.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components","nome":"NotifyPasswordReuse","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: avisar sobre senha repetida|SmartScreen: warn about reused passwords|||Usar a senha da empresa em outro site espalha o risco de vazamento. O aviso corrige o hábito.|Using the company password on another site spreads the risk of a leak. The warning corrects the habit.||
18.10.77.1.4:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components","nome":"NotifyUnsafeApp","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: avisar sobre senha salva em texto|SmartScreen: warn about passwords saved as text|||Senha anotada no Bloco de Notas ou no Word fica aberta para quem achar o arquivo.|A password written in Notepad or Word is open to whoever finds the file.||
18.10.77.1.5:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WTDS\\Components","nome":"ServiceEnabled","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|SmartScreen: ligar a proteção contra phishing|SmartScreen: turn on phishing protection|||É o que liga a proteção contra phishing do SmartScreen. Sem ela, os avisos sobre senha não aparecem.|This is what turns on SmartScreen's phishing protection. Without it, the password warnings do not appear.||
18.10.77.2.1:ms2012|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting\\Consent","nome":"DefaultConsent","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Perguntar antes de mandar relatório de erro|Ask before sending an error report|||Alguém decide se aquele relatório pode sair da empresa, em vez de ele ir sozinho.|Someone decides whether that report can leave the company, instead of it going by itself.||
18.10.77.3:ms2012|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Windows Error Reporting","nome":"AutoApproveOSDumps","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não mandar sozinho a memória de um travamento|Do not send crash memory automatically|||A memória gravada quando o sistema trava pode ter senha e dado de cliente. Não deve sair sem alguém decidir.|The memory saved when the system crashes may hold passwords and customer data. It should not leave without someone deciding.||
18.10.79.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\GameDVR","nome":"AllowGameDVR","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Desligar a gravação de jogos|Turn off game recording|A gravação de tela pela Game Bar (Win+G) deixa de funcionar.|Screen recording with Game Bar (Win+G) stops working.|Gravar e transmitir a tela é um jeito fácil de vazar informação sem perceber.|Recording and streaming the screen is an easy way to leak information without noticing.||
18.10.80.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Policies\\PassportForWork\\Biometrics","nome":"EnableESSwithSupportedPeripherals","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Isolar a biometria do Windows Hello (ESS)|Isolate Windows Hello biometrics (ESS)|Leitor ou câmera externa pode parar no Windows Hello.|External readers or cameras may stop working in Windows Hello.|Mantém a biometria do Windows Hello numa área isolada quando o aparelho permite.|Keeps Windows Hello biometrics in an isolated area when the device allows it.||
18.10.80.2:ms2016 18.10.81.2:w11,dc2019,ms2022,ms2019|baixo|registro||[{"aceitos":[0,1],"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsInkWorkspace","nome":"AllowWindowsInkWorkspace","op":"em","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Barrar o Windows Ink na tela de bloqueio|Block Windows Ink on the lock screen|||O espaço de escrita à mão não deve abrir com a tela bloqueada.|The handwriting space should not open while the screen is locked.||
18.10.81.1:ms2016,ms2012 18.10.82.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Installer","nome":"EnableUserControl","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não deixar o usuário mudar opções do instalador|Do not let users change installer options|Instalador MSI que pede opções ao usuário pode falhar.|MSI installers that ask the user for options may fail.|Mudar opções de um instalador que roda como sistema permite gravar arquivo onde não se devia.|Changing options of an installer that runs as system makes it possible to write files where they should not go.||
18.10.81.2:ms2016,ms2012 18.10.82.2:dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer","nome":"AlwaysInstallElevated","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não instalar MSI sempre com privilégio|Do not always install MSI with privileges|||Ligado, qualquer pessoa monta um MSI e vira administradora da máquina.|When on, anyone can build an MSI and become administrator of the machine.||
18.10.82.1:ms2016,ms2012 18.10.83.1:dc2019,ms2019 18.10.83.2:ms2022|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\policies\\system","nome":"DisableAutomaticRestartSignOn","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não entrar sozinho após reiniciar|Do not sign in automatically after a restart|||Depois de uma atualização, a máquina não deve entrar sozinha na sessão da última pessoa.|After an update, the machine should not sign in by itself to the last person's session.||
18.10.82.2:w11|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\Installer","nome":"AlwaysInstallElevated","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não instalar MSI sempre com privilégio|Do not always install MSI with privileges|||Ligado, qualquer pessoa monta um MSI e vira administradora da máquina.|When on, anyone can build an MSI and become administrator of the machine.||
18.10.83.1:ms2022|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableMPR","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não entregar a senha a provedores de rede|Do not hand the password to network providers|||O Windows entregaria a senha aberta aos provedores de rede instalados, e um deles pode ser falso.|Windows would hand the clear-text password to the installed network providers, and one of them may be fake.||
18.10.83.1:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"EnableMPR","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não entregar a senha a provedores de rede|Do not hand the password to network providers|VPN, Citrix e outros que reaproveitam a senha do logon passam a pedi-la de novo.|VPN, Citrix and others that reuse the logon password start asking for it again.|O Windows entregaria a senha aberta aos provedores de rede instalados, e um deles pode ser falso.|Windows would hand the clear-text password to the installed network providers, and one of them may be fake.||
18.10.83.2:w11|baixo|registro||[{"chave":"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System","nome":"DisableAutomaticRestartSignOn","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Não entrar sozinho após reiniciar|Do not sign in automatically after a restart|||Depois de uma atualização, a máquina não deve entrar sozinha na sessão da última pessoa.|After an update, the machine should not sign in by itself to the last person's session.||
18.10.87.1:ms2012|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging","nome":"EnableScriptBlockLogging","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|PowerShell: registrar os scripts executados|PowerShell: log executed scripts|||O log guarda o código que rodou de fato, mesmo que tenha chegado embaralhado.|The log keeps the code that actually ran, even if it arrived scrambled.||
18.10.87.2:ms2012|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription","nome":"EnableTranscripting","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|PowerShell: gravar as sessões em arquivo|PowerShell: record sessions to a file|Grava em arquivo tudo o que se digita no PowerShell: ocupa disco e pode guardar senha escrita em comando.|Records everything typed in PowerShell to a file: it takes disk space and may keep passwords typed in commands.|Numa investigação, dá para ver cada comando digitado e o que ele respondeu.|In an investigation, each typed command and its answer can be seen.||
18.10.89.1.1:ms2016,ms2012 18.10.90.1.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Client","nome":"AllowBasic","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Cliente WinRM: recusar autenticação básica|WinRM client: refuse basic authentication|Ferramenta que usa WinRM com autenticação básica para. Se o Ansible chega por aqui, use Kerberos ou HTTPS antes.|Tools that use WinRM with basic authentication stop. If Ansible comes in this way, move to Kerberos or HTTPS first.|A autenticação básica manda a senha quase aberta. Quem escuta a rede a lê.|Basic authentication sends the password almost in the clear. Whoever listens to the network reads it.||
18.10.89.1.2:ms2016,ms2012 18.10.90.1.2:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Client","nome":"AllowUnencryptedTraffic","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Cliente WinRM: recusar tráfego sem cifra|WinRM client: refuse unencrypted traffic|Ferramenta que usa WinRM sem cifra para. Se o Ansible chega por aqui, use Kerberos ou HTTPS antes.|Tools that use WinRM without encryption stop. If Ansible comes in this way, move to Kerberos or HTTPS first.|Comando e resposta de administração não devem passar sem cifra.|Administration commands and responses should not travel unencrypted.||
18.10.89.1.3:ms2016,ms2012 18.10.90.1.3:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Client","nome":"AllowDigest","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Cliente WinRM: recusar autenticação Digest|WinRM client: refuse Digest authentication|Ferramenta que usa WinRM com Digest para.|Tools that use WinRM with Digest stop.|O Digest é fraco e aceita ser repassado por quem está no meio do caminho.|Digest is weak and can be relayed by someone in the middle.||
18.10.89.2.1:ms2016,ms2012 18.10.90.2.1:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Service","nome":"AllowBasic","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Serviço WinRM: recusar autenticação básica|WinRM service: refuse basic authentication|Ferramenta que usa WinRM com autenticação básica para. Se o Ansible chega por aqui, use Kerberos ou HTTPS antes.|Tools that use WinRM with basic authentication stop. If Ansible comes in this way, move to Kerberos or HTTPS first.|O serviço deixa de receber senha codificada só em Base64, que qualquer um desfaz.|The service stops accepting passwords merely encoded in Base64, which anyone can undo.||
18.10.89.2.3:ms2016,ms2012 18.10.90.2.3:dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Service","nome":"AllowUnencryptedTraffic","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Serviço WinRM: recusar tráfego sem cifra|WinRM service: refuse unencrypted traffic|Ferramenta que usa WinRM sem cifra para. Se o Ansible chega por aqui, use Kerberos ou HTTPS antes.|Tools that use WinRM without encryption stop. If Ansible comes in this way, move to Kerberos or HTTPS first.|Recusa administração remota sem cifra, mesmo que o cliente peça.|Refuses unencrypted remote administration, even if the client asks for it.||
18.10.89.2.4:ms2016,ms2012 18.10.90.2.4:w11,dc2019,ms2022,ms2019|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WinRM\\Service","nome":"DisableRunAs","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Serviço WinRM: não guardar credencial RunAs|WinRM service: do not store RunAs credentials|Endpoint de PowerShell com credencial RunAs deixa de funcionar.|PowerShell endpoints with RunAs credentials stop working.|Credencial guardada no WinRM para rodar como outra conta pode ser reaproveitada por um invasor.|A credential stored in WinRM to run as another account can be reused by an intruder.||
18.10.90.2.3:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service","nome":"AllowUnencryptedTraffic","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Serviço WinRM: recusar tráfego sem cifra|WinRM service: refuse unencrypted traffic|Ferramenta que usa WinRM sem cifra para. Se o Ansible chega por aqui, use Kerberos ou HTTPS antes.|Tools that use WinRM without encryption stop. If Ansible comes in this way, move to Kerberos or HTTPS first.|Recusa administração remota sem cifra, mesmo que o cliente peça.|Refuses unencrypted remote administration, even if the client asks for it.||
18.10.92.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Sandbox","nome":"AllowClipboardRedirection","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Sandbox: sem área de transferência compartilhada|Sandbox: no shared clipboard|||O que se copia na máquina ficaria visível para o programa suspeito aberto na Sandbox.|What is copied on the machine would be visible to the suspicious program open in Sandbox.||
18.10.92.2.1:ms2016 18.10.93.2.1:w11,dc2019,ms2022,ms2019|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender Security Center\\App and Browser protection","nome":"DisallowExploitProtectionOverride","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Impedir o usuário de mudar a proteção contra exploração|Prevent users from changing exploit protection|||O usuário não desliga as proteções contra exploração que a empresa definiu.|Users cannot turn off the exploit protections the company defined.||
18.10.92.3:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Sandbox","nome":"AllowNetworking","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Sandbox: sem acesso à rede|Sandbox: no network access|A Área Restrita do Windows (Sandbox) fica sem rede.|Windows Sandbox is left without a network.|Sem rede, o programa em teste na Sandbox não ataca a empresa nem busca o resto do código.|Without a network, the program being tested in Sandbox does not attack the company or fetch the rest of the code.||
18.10.93.1.1:ms2016,ms2012 18.10.94.1.1:ms2022,ms2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoRebootWithLoggedOnUsers","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Reiniciar para atualizar mesmo com alguém conectado|Restart to update even with someone signed in|Atualização automática pode reiniciar o servidor fora da janela.|Automatic updates may restart the server outside the maintenance window.|Atualização sem reinício não corrige nada. A máquina reinicia mesmo com alguém conectado.|An update without a restart fixes nothing. The machine restarts even with someone signed in.||
18.10.93.2.1:ms2016,ms2012 18.10.94.2.1:ms2022,ms2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoUpdate","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Ligar as atualizações automáticas|Turn on automatic updates|Atualização automática pode reiniciar o servidor fora da janela. Se outra ferramenta cuida dos patches, o Windows Update passa a agir em paralelo a ela.|Automatic updates may restart the server outside the maintenance window. If another tool handles the patches, Windows Update starts acting alongside it.|A maior parte dos ataques usa falha que já tem correção. Atualizar sozinho encurta essa janela.|Most attacks use a flaw that already has a fix. Updating automatically shortens that window.||
18.10.93.2.2:ms2016,ms2012 18.10.94.2.2:ms2022,ms2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"ScheduledInstallDay","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Instalar atualizações em qualquer dia|Install updates on any day|Atualização automática pode reiniciar o servidor fora da janela.|Automatic updates may restart the server outside the maintenance window.|Todo dia é dia de instalar. Marcar um só deixaria a máquina até uma semana sem a correção.|Every day is a day to install. Setting just one would leave the machine up to a week without the fix.||
18.10.93.4.1:ms2016 18.10.94.4.1:dc2019,ms2022,ms2019 18.10.94.4.2:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"ManagePreviewBuildsPolicyValue","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Barrar versões de teste do Windows|Block Windows preview builds|||Versão de teste do Windows é instável e manda mais dados para a Microsoft.|Preview versions of Windows are unstable and send more data to Microsoft.||
18.10.93.4.2:ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"DeferFeatureUpdates","op":"eq","tipo":"REG_DWORD","valor":1},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","limite":180,"nome":"DeferFeatureUpdatesPeriodInDays","op":"min","tipo":"REG_DWORD","valor":180}]|18.10 Componentes do Windows|18.10 Windows components|Adiar versão nova do Windows por 180 dias|Defer new Windows versions for 180 days|||Correção de segurança chega logo. Versão nova pode esperar meio ano, até os problemas dela aparecerem nos outros.|Security fixes arrive soon. A new version can wait half a year, until its problems show up elsewhere.||
18.10.93.4.3:ms2016 18.10.94.4.2:ms2022,ms2019 18.10.94.4.3:w11|medio|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"DeferQualityUpdates","op":"eq","tipo":"REG_DWORD","valor":1},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"DeferQualityUpdatesPeriodInDays","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Receber a correção mensal sem adiamento|Receive the monthly fix without deferral|Patches chegam no dia do lançamento, sem período de prova.|Patches arrive on release day, with no trial period.|Sem adiamento, a correção chega no dia em que sai, que é também o dia em que atacantes começam a estudá-la.|Without deferral, the fix arrives on the day it is released, which is also when attackers start studying it.||
18.10.94.1.1:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoRebootWithLoggedOnUsers","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Reiniciar para atualizar mesmo com alguém conectado|Restart to update even with someone signed in|Atualização automática pode reiniciar o controlador de domínio fora da janela.|Automatic updates may restart the domain controller outside the maintenance window.|Atualização sem reinício não corrige nada. A máquina reinicia mesmo com alguém conectado.|An update without a restart fixes nothing. The machine restarts even with someone signed in.||
18.10.94.1.1:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoRebootWithLoggedOnUsers","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Reiniciar para atualizar mesmo com alguém conectado|Restart to update even with someone signed in|A máquina pode reiniciar com o usuário trabalhando.|The machine may restart while the user is working.|Atualização sem reinício não corrige nada. A máquina reinicia mesmo com alguém conectado.|An update without a restart fixes nothing. The machine restarts even with someone signed in.||
18.10.94.2.1:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoUpdate","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Ligar as atualizações automáticas|Turn on automatic updates|Atualização automática pode reiniciar o controlador de domínio fora da janela. Se outra ferramenta cuida dos patches, o Windows Update passa a agir em paralelo a ela.|Automatic updates may restart the domain controller outside the maintenance window. If another tool handles the patches, Windows Update starts acting alongside it.|A maior parte dos ataques usa falha que já tem correção. Atualizar sozinho encurta essa janela.|Most attacks use a flaw that already has a fix. Updating automatically shortens that window.||
18.10.94.2.1:w11|alto|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"NoAutoUpdate","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Ligar as atualizações automáticas|Turn on automatic updates|Se outra ferramenta cuida dos patches, o Windows Update passa a agir em paralelo a ela.|If another tool handles the patches, Windows Update starts acting alongside it.|A maior parte dos ataques usa falha que já tem correção. Atualizar sozinho encurta essa janela.|Most attacks use a flaw that already has a fix. Updating automatically shortens that window.||
18.10.94.2.2:dc2019|critico|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"ScheduledInstallDay","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Instalar atualizações em qualquer dia|Install updates on any day|Atualização automática pode reiniciar o controlador de domínio fora da janela.|Automatic updates may restart the domain controller outside the maintenance window.|Todo dia é dia de instalar. Marcar um só deixaria a máquina até uma semana sem a correção.|Every day is a day to install. Setting just one would leave the machine up to a week without the fix.||
18.10.94.2.2:w11|medio|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU","nome":"ScheduledInstallDay","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Instalar atualizações em qualquer dia|Install updates on any day|Se outra ferramenta cuida dos patches, o Windows Update passa a agir em paralelo a ela.|If another tool handles the patches, Windows Update starts acting alongside it.|Todo dia é dia de instalar. Marcar um só deixaria a máquina até uma semana sem a correção.|Every day is a day to install. Setting just one would leave the machine up to a week without the fix.||
18.10.94.2.3:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"AllowTemporaryEnterpriseFeatureControl","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não ligar sozinho recursos novos do Windows|Do not turn on new Windows features automatically|||Recursos novos entregues pela atualização mensal só entram quando a empresa decidir.|New features delivered by the monthly update only come in when the company decides.||
18.10.94.2.4:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"SetDisablePauseUXAccess","op":"eq","tipo":"REG_DWORD","valor":1}]|18.10 Componentes do Windows|18.10 Windows components|Tirar o botão de pausar atualizações|Remove the pause updates button|||A pessoa não adia as atualizações por semanas.|People do not postpone updates for weeks.||
18.10.94.4.1:w11|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"SetAllowOptionalContent","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Não instalar atualizações opcionais|Do not install optional updates|||Atualização opcional ainda está em prova e pode trazer defeito.|Optional updates are still on trial and may bring defects.||
18.10.94.4.2:dc2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"DeferQualityUpdates","op":"eq","tipo":"REG_DWORD","valor":1},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate","nome":"DeferQualityUpdatesPeriodInDays","op":"eq","tipo":"REG_DWORD","valor":0}]|18.10 Componentes do Windows|18.10 Windows components|Receber a correção mensal sem adiamento|Receive the monthly fix without deferral|Patches chegam ao controlador no dia do lançamento, sem período de prova.|Patches reach the controller on release day, with no trial period.|Sem adiamento, a correção chega no dia em que sai, que é também o dia em que atacantes começam a estudá-la.|Without deferral, the fix arrives on the day it is released, which is also when attackers start studying it.||
18.11.1:w11,dc2019,ms2022,ms2019|alto|registro||[{"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\WinHttp","nome":"DisableWpad","op":"eq","tipo":"REG_DWORD","valor":1}]|18.11 Ajustes extras|18.11 Extra settings|Não procurar proxy sozinho (WPAD)|Do not look for a proxy automatically (WPAD)|Se o proxy é distribuído por WPAD, a navegação para.|If the proxy is distributed over WPAD, browsing stops.|A máquina procura um proxy na rede e aceita o primeiro que responder. Um falso passa a ver todo o tráfego.|The machine looks for a proxy on the network and accepts the first one to answer. A fake one gets to see all the traffic.||
18.11.2:w11,ms2022|medio|registro||[{"aceitos":[256,287],"chave":"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings","nome":"DisableProxyAuthenticationSchemes","op":"em","tipo":"REG_DWORD","valor":256}]|18.11 Ajustes extras|18.11 Extra settings|Limitar a autenticação em proxy|Limit proxy authentication|Proxy local com autenticação integrada deixa de funcionar.|Local proxies with integrated authentication stop working.|Um proxy falso pede autenticação e recolhe a credencial. Menos métodos aceitos, menos chance.|A fake proxy asks for authentication and collects the credential. Fewer accepted methods, less chance.||
19.1.3.1:ms2012|medio|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop","nome":"ScreenSaveActive","op":"eq","tipo":"REG_SZ","valor":"1"}]|19.1 Proteção de tela (usuário)|19.1 Screen saver (user)|Ligar a proteção de tela|Turn on the screen saver|A tela do servidor bloqueia quando fica parada.|The server screen locks when idle.|É ela que bloqueia a tela de quem levantou e esqueceu a sessão aberta.|This is what locks the screen of whoever got up and forgot the session open.||
19.1.3.2:ms2012|medio|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop","nome":"ScreenSaverIsSecure","op":"eq","tipo":"REG_SZ","valor":"1"}]|19.1 Proteção de tela (usuário)|19.1 Screen saver (user)|Pedir senha ao voltar da proteção de tela|Ask for the password when leaving the screen saver|É preciso digitar a senha para voltar da proteção de tela.|The password has to be typed to leave the screen saver.|Sem pedir senha, a proteção de tela só enfeita: basta mexer o mouse para entrar.|Without asking for a password, the screen saver is just decoration: moving the mouse is enough to get in.||
19.1.3.3:ms2012|medio|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\Control Panel\\Desktop","maximo":900,"minimo":1,"nome":"ScreenSaveTimeOut","op":"faixa","tipo":"REG_SZ","valor":"900"}]|19.1 Proteção de tela (usuário)|19.1 Screen saver (user)|Ligar a proteção de tela em até 15 minutos|Start the screen saver within 15 minutes|A tela bloqueia após 15 minutos parada.|The screen locks after 15 idle minutes.|Quanto mais tempo a sessão fica aberta sozinha, mais chance de alguém usar.|The longer the session stays open alone, the greater the chance of someone using it.||
19.5.1.1|baixo|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications","nome":"NoToastApplicationNotificationOnLockScreen","op":"eq","tipo":"REG_DWORD","valor":1}]|19.5 Menu Iniciar (usuário)|19.5 Start menu (user)|Esconder avisos do Windows na tela de bloqueio|Hide Windows notices on the lock screen|||Notificação na tela bloqueada mostra a conversa a quem passa.|Notifications on the locked screen show the conversation to whoever passes by.||
19.7.4.1:ms2012 19.7.5.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments","nome":"SaveZoneInformation","op":"eq","tipo":"REG_DWORD","valor":2}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Marcar anexos que vieram de fora|Mark attachments that came from outside|||O anexo guarda a marca de que veio de fora, e o Windows avisa antes de abrir.|The attachment keeps the mark that it came from outside, and Windows warns before opening it.||
19.7.4.2:ms2012 19.7.5.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments","nome":"ScanWithAntiVirus","op":"eq","tipo":"REG_DWORD","valor":3}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Passar o antivírus ao abrir anexos|Run the antivirus when opening attachments|||Todo anexo passa pelo antivírus na hora de abrir.|Every attachment goes through the antivirus when opened.||
19.7.8.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\CloudContent","nome":"ConfigureWindowsSpotlight","op":"eq","tipo":"REG_DWORD","valor":2}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Desligar o Windows Spotlight na tela de bloqueio|Turn off Windows Spotlight on the lock screen|||As imagens da tela de bloqueio vêm da internet, com propaganda e links.|The lock screen images come from the internet, with advertising and links.||
19.7.8.2:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\CloudContent","nome":"DisableThirdPartySuggestions","op":"eq","tipo":"REG_DWORD","valor":1}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Tirar conteúdo de terceiros do Spotlight|Remove third-party content from Spotlight|||Sugestão de terceiros é propaganda e pode levar a um site ruim.|Third-party suggestions are advertising and may lead to a bad site.||
19.7.8.5:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\CloudContent","nome":"DisableSpotlightCollectionOnDesktop","op":"eq","tipo":"REG_DWORD","valor":1}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Tirar o Spotlight da área de trabalho|Remove Spotlight from the desktop|||Tira da área de trabalho as imagens com links buscadas na internet.|Removes from the desktop the images with links fetched from the internet.||
19.7.25.1:ms2012 19.7.26.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","nome":"NoInplaceSharing","op":"eq","tipo":"REG_DWORD","valor":1}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Não compartilhar pastas do perfil|Do not share profile folders|||Compartilhar uma pasta do perfil abre documentos à rede sem ninguém do suporte saber.|Sharing a profile folder opens documents to the network without anyone in support knowing.||
19.7.40.1:ms2012 19.7.44.1:ms2016|baixo|registro||[{"chave":"HKU\\*\\Software\\Policies\\Microsoft\\Windows\\Installer","nome":"AlwaysInstallElevated","op":"eq","tipo":"REG_DWORD","valor":0}]|19.7 Componentes do Windows (usuário)|19.7 Windows components (user)|Não instalar MSI com privilégio (usuário)|Do not install MSI with privileges (user)|||O ajuste só abre a brecha se estiver ligado na máquina e no usuário. Fechar os dois lados garante.|The setting only opens the gap if it is on for both the machine and the user. Closing both sides makes sure.||
P.1.1:w11,dc2019,ms2022,ms2019,ms2016|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging","nome":"EnableScriptBlockLogging","op":"eq","tipo":"REG_DWORD","valor":1}]|P.1 Próprios: registro do PowerShell|P.1 Own: PowerShell logging|PowerShell: registrar o conteúdo dos scripts|PowerShell: log the content of scripts|Senha escrita dentro de um script aparece no log. Restrinja quem pode ler.|Passwords written inside a script show up in the log. Restrict who can read it.|Mostra o código que rodou de verdade, mesmo quando ele chega embaralhado para enganar o antivírus.|Shows the code that really ran, even when it arrives scrambled to fool the antivirus.||
P.1.2|baixo|registro||[{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging","nome":"EnableModuleLogging","op":"eq","tipo":"REG_DWORD","valor":1},{"chave":"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames","nome":"*","op":"eq","tipo":"REG_SZ","valor":"*"}]|P.1 Próprios: registro do PowerShell|P.1 Own: PowerShell logging|PowerShell: registrar os comandos de todos os módulos|PowerShell: log the commands of every module|Senha passada como parâmetro aparece no log. Restrinja quem pode ler.|Passwords passed as parameters show up in the log. Restrict who can read it.|Guarda cada comando com seus parâmetros. Completa o registro de scripts quando o ataque usa só comandos prontos.|Keeps each command with its parameters. Complements script logging when the attack only uses ready-made commands.||
P.2.1|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Security","limite":524288,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":524288}]|P.2 Próprios: tamanho dos logs|P.2 Own: log size|Log de segurança: 512 MB ou mais|Security log: 512 MB or more|||Com a auditoria mais completa, o log cresce mais rápido. Mais espaço guarda mais dias para investigar.|With fuller auditing, the log grows faster. More space keeps more days to investigate.||
P.2.2:w11,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\System","limite":131072,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":131072}]|P.2 Próprios: tamanho dos logs|P.2 Own: log size|Log do sistema: 128 MB ou mais|System log: 128 MB or more|||Serviço instalado, queda e reinício ficam aqui. Com mais espaço, a história não some em poucos dias.|Installed services, crashes and restarts are here. With more space, the history does not vanish in a few days.||
P.2.3:w11,ms2019,ms2016,ms2012|baixo|registro||[{"chave":"HKLM\\Software\\Policies\\Microsoft\\Windows\\EventLog\\Application","limite":131072,"nome":"MaxSize","op":"min","tipo":"REG_DWORD","valor":131072}]|P.2 Próprios: tamanho dos logs|P.2 Own: log size|Log de aplicativos: 128 MB ou mais|Application log: 128 MB or more|||Antivírus, banco de dados e outros programas escrevem aqui, e um deles sozinho pode encher um log pequeno.|Antivirus, databases and other programs write here, and one of them alone can fill a small log.||
P.2.4|baixo|log||[{"log":"Windows PowerShell","valor":268435456}]|P.2 Próprios: tamanho dos logs|P.2 Own: log size|Log antigo do PowerShell: 256 MB ou mais|Legacy PowerShell log: 256 MB or more|||Registra quando o PowerShell abre, inclusive nas versões antigas, que não escrevem no log novo.|Records when PowerShell starts, including old versions, which do not write to the new log.||
P.2.5|baixo|log||[{"log":"Microsoft-Windows-PowerShell/Operational","valor":268435456}]|P.2 Próprios: tamanho dos logs|P.2 Own: log size|Log de comandos do PowerShell: 256 MB ou mais|PowerShell command log: 256 MB or more|||É para cá que vai o conteúdo dos scripts. No tamanho padrão, um script grande já apaga o que veio antes.|This is where the content of scripts goes. At the default size, one large script already erases what came before.||
P.3.1|baixo|auditoria||[{"guid":"{0CCE9241-69AE-11D9-BED3-505054503030}","nome":"Other Account Logon Events","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar outras conferências de credencial|Audit other credential validations|||Cobre pedidos de credencial que não entram nas categorias de senha e de Kerberos.|Covers credential requests that do not fall into the password and Kerberos categories.||
P.3.2|baixo|auditoria||[{"guid":"{0CCE9236-69AE-11D9-BED3-505054503030}","nome":"Computer Account Management","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar contas de computador: êxito e falha|Audit computer accounts: success and failure|||Conta de computador criada fora de hora é um jeito conhecido de ganhar poder no domínio.|A computer account created at an odd time is a known way to gain power in the domain.||
P.3.3|baixo|auditoria||[{"guid":"{0CCE923A-69AE-11D9-BED3-505054503030}","nome":"Other Account Management Events","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar consultas à política de senhas: êxito e falha|Audit password policy queries: success and failure|||Mostra quem leu o hash de uma senha ou testou senhas contra a política.|Shows who read a password hash or tested passwords against the policy.||
P.3.4:w11,dc2019,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9237-69AE-11D9-BED3-505054503030}","nome":"Security Group Management","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar grupos de segurança: êxito e falha|Audit security groups: success and failure|||A tentativa negada de entrar num grupo de administradores também interessa, não só a que deu certo.|A denied attempt to join an administrators group matters too, not just the one that worked.||
P.3.5|baixo|auditoria||[{"guid":"{0CCE922E-69AE-11D9-BED3-505054503030}","nome":"RPC Events","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar conexões RPC|Audit RPC connections|||RPC é o caminho de muita administração remota, e também de quem tenta pular de uma máquina para outra.|RPC is the path of much remote administration, and also of whoever tries to jump from one machine to another.||
P.3.6:dc2019|medio|auditoria||[{"guid":"{0CCE923E-69AE-11D9-BED3-505054503030}","nome":"Detailed Directory Service Replication","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar a replicação do domínio em detalhe|Audit domain replication in detail|Em domínio com muitos controladores, gera muitos eventos.|In a domain with many controllers, it generates many events.|Ajuda a ver uma máquina pedindo cópia do diretório como se fosse um controlador.|Helps spot a machine asking for a copy of the directory as if it were a controller.||
P.3.7:dc2019|baixo|auditoria||[{"guid":"{0CCE923C-69AE-11D9-BED3-505054503030}","nome":"Directory Service Changes","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar mudanças no diretório: êxito e falha|Audit directory changes: success and failure|||Guarda também a mudança que foi negada, sinal de alguém testando até onde consegue ir.|Also keeps the change that was denied, a sign of someone testing how far they can go.||
P.3.8:dc2019|baixo|auditoria||[{"guid":"{0CCE923D-69AE-11D9-BED3-505054503030}","nome":"Directory Service Replication","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar a replicação do domínio|Audit domain replication|||Mostra quando a cópia do diretório entre controladores começa, termina ou falha.|Shows when copying the directory between controllers starts, ends or fails.||
P.3.9:dc2019,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9217-69AE-11D9-BED3-505054503030}","nome":"Account Lockout","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar bloqueio de contas: êxito e falha|Audit account lockouts: success and failure|||Registra os dois lados do bloqueio, para acompanhar tentativa de adivinhar senha.|Records both sides of the lockout, to follow password guessing attempts.||
P.3.10:w11,dc2019,ms2019|baixo|auditoria||[{"guid":"{0CCE9249-69AE-11D9-BED3-505054503030}","nome":"Group Membership","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar os grupos de quem entra: êxito e falha|Audit the groups of whoever signs in: success and failure|||Guarda o poder que a pessoa tinha no momento do logon, mesmo se o grupo mudar depois.|Keeps the power the person had at logon time, even if the group changes later.||
P.3.11|baixo|auditoria||[{"guid":"{0CCE9243-69AE-11D9-BED3-505054503030}","nome":"Network Policy Server","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar o servidor de acesso à rede (NPS)|Audit the network policy server (NPS)|||Registra quem foi aceito ou recusado na rede pelo NPS. Sem o NPS, não gera nada.|Records who was accepted or refused on the network by NPS. Without NPS, it generates nothing.||
P.3.12:w11,dc2019,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE921B-69AE-11D9-BED3-505054503030}","nome":"Special Logon","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar logon com poder de administrador: êxito e falha|Audit logons with administrator power: success and failure|||Logon de conta poderosa é o que mais importa seguir numa investigação.|The logon of a powerful account is what matters most to follow in an investigation.||
P.3.13:dc2019|medio|auditoria||[{"guid":"{0CCE9244-69AE-11D9-BED3-505054503030}","nome":"Detailed File Share","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar arquivos de compartilhamentos: êxito e falha|Audit files in shares: success and failure|Um evento por arquivo aberto, inclusive a leitura das políticas por todas as máquinas do domínio.|One event per opened file, including policy reads by every machine in the domain.|Mostra qual arquivo foi aberto pela rede, e não só o que foi negado.|Shows which file was opened over the network, not only what was denied.||
P.3.13:w11,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE9244-69AE-11D9-BED3-505054503030}","nome":"Detailed File Share","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar arquivos de compartilhamentos: êxito e falha|Audit files in shares: success and failure|Um evento por arquivo aberto: em servidor de arquivos o log de segurança enche rápido.|One event per opened file: on file servers the security log fills up quickly.|Mostra qual arquivo foi aberto pela rede, e não só o que foi negado.|Shows which file was opened over the network, not only what was denied.||
P.3.14:w11,ms2019,ms2012|baixo|auditoria||[{"guid":"{0CCE922F-69AE-11D9-BED3-505054503030}","nome":"Audit Policy Change","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar mudanças na própria auditoria: êxito e falha|Audit changes to auditing itself: success and failure|||Quem quer se esconder tenta desligar a auditoria. A tentativa que falhou também precisa aparecer.|Whoever wants to hide tries to turn off auditing. The attempt that failed needs to show up too.||
P.3.15:ms2019|baixo|auditoria||[{"guid":"{0CCE9228-69AE-11D9-BED3-505054503030}","nome":"Sensitive Privilege Use","valor":3}]|P.3 Próprios: auditoria|P.3 Own: audit|Auditar uso de direitos sensíveis: êxito e falha|Audit the use of sensitive rights: success and failure|||Mostra quem tentou usar um direito poderoso do Windows e não conseguiu.|Shows who tried to use a powerful Windows right and failed.||
'@ -split '\r?\n'
}

# ----------------------------------------------------------------------------------------------

if ($Silent) { $Yes = $true }

# Com ". .\ArmorW.ps1" só carrega as funções (é o que os testes fazem).
if ($MyInvocation.InvocationName -ne '.') {
    if ($env:PROCESSOR_ARCHITEW6432 -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'))) {
        Invoke-Versao64 $PSBoundParameters
        exit $LASTEXITCODE
    }
    try { $codigo = Invoke-Principal }
    catch {
        $causa = Get-CausaErro $_
        Write-Recusa @causa
        $codigo = 1
    }
    if ($Silent) {
        $script:Saida.codigo = $codigo
        $script:Saida.resultado = @('ok', 'falha', 'requisito')[$codigo]
        $script:Saida.mensagens = @($script:Mensagens | Select-Object -First 20)
        Write-Output (ConvertTo-JsonAscii $script:Saida)
    }
    exit $codigo
}
