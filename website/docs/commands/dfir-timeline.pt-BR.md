# Comandos de Linha do Tempo DFIR

## Assistente de Varredura

O comando `dfir-timeline` agora tem um assistente de varredura habilitado por padrão.
Isso tem o objetivo de ajudar os usuários a escolher facilmente quais regras de detecção desejam habilitar de acordo com suas necessidades e preferências.
Os conjuntos de regras de detecção a serem carregados são baseados nas listas oficiais do projeto Sigma.
Os detalhes são explicados [neste post do blog](https://blog.sigmahq.io/introducing-sigma-rule-packages-releases-76043ce42e81).
Você pode desativar facilmente o assistente e usar o Hayabusa de sua forma tradicional adicionando a opção `-w, --no-wizard`.

### Regras Core

O conjunto de regras `core` habilita regras que têm um status de `test` ou `stable` e um nível de `high` ou `critical`.
Essas são regras de alta qualidade, com alto grau de confiança e relevância, e não devem produzir muitos falsos positivos.
O status da regra é `test` ou `stable`, o que significa que nenhum falso positivo foi relatado por mais de 6 meses.
As regras corresponderão a técnicas de atacantes, atividades suspeitas genéricas ou comportamentos maliciosos.
É o mesmo que usar as opções `--exclude-status deprecated,unsupported,experimental --min-level high`.

### Regras Core+

O conjunto de regras `core+` habilita regras que têm um status de `test` ou `stable` e um nível de `medium` ou superior.
As regras `medium` geralmente precisam de ajustes adicionais, pois certas aplicações, comportamentos legítimos de usuários ou scripts de uma organização podem ser correspondidos.
É o mesmo que usar as opções `--exclude-status deprecated,unsupported,experimental --min-level medium`.

### Regras Core++

O conjunto de regras `core++` habilita regras que têm um status de `experimental`, `test` ou `stable` e um nível de `medium` ou superior.
Essas regras são de ponta.
Elas são validadas contra os arquivos evtx de referência disponíveis no projeto SigmaHQ e revisadas por múltiplos engenheiros de detecção.
Fora isso, são praticamente não testadas a princípio.
Use-as se você quiser detectar ameaças o mais cedo possível, ao custo de gerenciar um limite mais alto de falsos positivos.
É o mesmo que usar as opções `--exclude-status deprecated,unsupported --min-level medium`.

### Regras Complementares de Ameaças Emergentes (Emerging Threats - ET)

O conjunto de regras `Emerging Threats (ET)` habilita regras que têm uma tag de `detection.emerging_threats`.
Essas regras têm como alvo ameaças específicas e são especialmente úteis para ameaças atuais sobre as quais ainda não há muita informação disponível.
Essas regras não devem ter muitos falsos positivos, mas perderão relevância com o tempo.
Quando essas regras não estão habilitadas, é o mesmo que usar a opção `--exclude-tag detection.emerging_threats`.
Ao executar o Hayabusa de forma tradicional sem o assistente, essas regras serão incluídas por padrão.

### Regras Complementares de Caça a Ameaças (Threat Hunting - TH)

O conjunto de regras `Threat Hunting (TH)` habilita regras que têm uma tag de `detection.threat_hunting`.
Essas regras podem detectar atividades maliciosas desconhecidas, no entanto, normalmente terão mais falsos positivos.
Quando essas regras não estão habilitadas, é o mesmo que usar a opção `--exclude-tag detection.threat_hunting`.
Ao executar o Hayabusa de forma tradicional sem o assistente, essas regras serão incluídas por padrão.

### SACLs de arquivos e chaves do Registro

Por padrão, até as duas opções **All** ignoram as regras Sigma que exigem uma lista de controle de acesso do sistema (SACL) em um arquivo ou em uma chave do Registro. Se o sistema de origem auditava o acesso a esses objetos, selecione **Yes** na pergunta sobre SACLs. Pressionar Enter seleciona **No**. Em scripts, use `-w -L` (`--no-wizard --enable-sacl-rules`). Essa opção só controla quais regras são carregadas e mantém as configurações de auditoria do Windows. A opção de canais `-A` não ativa essas regras.

```shell
hayabusa dfir-timeline -f Security.evtx -w -L
hayabusa pivot-keywords-list -f Security.evtx -w -L
```

## Filtragem de regras e registros de eventos baseada em Channel

A partir do Hayabusa v2.16.0, habilitamos um filtro baseado em Channel ao carregar arquivos `.evtx` e regras `.yml`.
O objetivo é tornar a varredura o mais eficiente possível, carregando apenas o que é necessário.
Embora seja possível haver múltiplos provedores em um único registro de eventos, não é comum ter múltiplos canais dentro de um único arquivo evtx.
Veja um exemplo de arquivo mesclado em [sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx).
Podemos usar isso a nosso favor verificando primeiro o campo `Channel` no primeiro registro de cada arquivo `.evtx` especificado para ser varrido.
Também verificamos quais regras `.yml` usam quais canais especificados no campo `Channel` da regra.

!!! warning "Arquivos EVTX com vários canais"

    O Hayabusa pressupõe que cada arquivo EVTX contém um único canal e o identifica pelo primeiro registro. Se uma exportação combinar vários canais, a análise padrão poderá deixar de detectar eventos de canais que só aparecem mais adiante no arquivo. Use `-A, --enable-all-rules` ao analisar esses arquivos EVTX.

Então, por exemplo, se um usuário quiser varrer `Security.evtx`, apenas regras que especificam `Channel: Security` serão usadas.
Não faz sentido carregar outras regras de detecção, por exemplo, regras que buscam apenas eventos no log `Application`, etc...
Observe que os campos de canal (Ex: `Channel: Security`) não são definidos **explicitamente** dentro das regras Sigma originais.
Para regras Sigma, os campos de canal e IDs de eventos são definidos **implicitamente** com os campos `service` e `category` sob `logsource`. (Ex: `service: security`)
Ao curar regras Sigma no repositório [hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules), nós desabstratimos o campo `logsource` e definimos explicitamente os campos de canal e ID de evento.
Explicamos como e por que fazemos isso em profundidade [aqui](https://github.com/Yamato-Security/sigma-to-hayabusa-converter).

Atualmente, existem apenas duas regras de detecção que não têm `Channel` definido e que se destinam a varrer todos os arquivos `.evtx`, que são as seguintes:

- [Possible Hidden Shellcode](https://github.com/Yamato-Security/hayabusa-rules/blob/main/hayabusa/builtin/UnkwnChannEID_Med_PossibleHiddenShellcode.yml)
- [Mimikatz Use](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/win_alert_mimikatz_keywords.yml)

Se você quiser usar essas duas regras e varrer todas as regras contra os arquivos `.evtx` carregados, então você precisará adicionar a opção `-A, --enable-all-rules` no comando `dfir-timeline`.
Em nossos benchmarks, a filtragem de regras geralmente proporciona uma melhoria de velocidade de 20% a 10x, dependendo de quais arquivos estão sendo varridos e, é claro, usa menos memória.

A filtragem de canal também é usada ao carregar arquivos `.evtx`.
Por exemplo, se você especificar uma regra que busca eventos com um canal de `Security`, então não faz sentido carregar arquivos `.evtx` que não são do log `Security`.
Em nossos benchmarks, isso proporciona um benefício de velocidade de cerca de 10% com varreduras normais e um aumento de desempenho de até mais de 60% ao varrer com uma única regra.
Use `-a, --scan-all-evtx-files` para incluir os arquivos que o filtro de canais ignoraria.

> Nota: A filtragem de canal funciona apenas com arquivos `.evtx` e você receberá um erro se tentar carregar registros de eventos de um arquivo JSON com `-J, --json-input` e também especificar `-A` ou `-a`.

## Comando `dfir-timeline`

O comando `dfir-timeline` cria uma linha do tempo forense de eventos. Escolha o formato de saída com `-t, --output-type`: `csv` (o padrão), `json` ou `jsonl`. O valor não diferencia maiúsculas de minúsculas (ex: `-t JSONL`).

- **CSV** é bom para importar linhas do tempo menores (geralmente menos de 2GB) em ferramentas como LibreOffice ou Timeline Explorer (todos os campos do evento são colocados em uma grande coluna `Details`).
- **JSON** é melhor para uma análise mais detalhada de grandes resultados com ferramentas como `jq`, pois os campos `Details` são separados.
- **JSONL** é mais rápido e produz um arquivo menor que JSON, o que é ideal para importar em ferramentas como o Elastic Stack.

As opções de **Saída CSV** `-M, --multiline` e `-S, --tab-separator` aplicam-se apenas à saída CSV e produzirão um erro se combinadas com um `-t` não-CSV.

```
Usage:
  hayabusa.exe dfir-timeline <INPUT> [OPTIONS]

Input:
  -d, --directory <DIR>  Directory of event logs (or images with --vhdx/--e01)
  -f, --file <FILE>      File path to one event log (or an image with --vhdx/--e01)
      --vhdx             Scan VHDX images read-only; -d searches up to three subdirectory levels
      --e01              Scan E01/Ex01 images read-only without extraction; -d searches three subdirectory levels
  -l, --live-analysis    Analyze the local C:\Windows\System32\winevt\Logs folder

General Options:
  -C, --clobber                        Overwrite files when saving
  -h, --help                           Show the help menu
  -J, --json-input                     Scan JSON formatted logs instead of .evtx (.json or .jsonl)
  -w, --no-wizard                      Skip the scan wizard and use the selected rule filters
  -Q, --quiet-errors                   Quiet errors mode: do not save error logs
  -x, --recover-records                Carve evtx records from slack space (default: disabled)
  -r, --rules <DIR/FILE>               Specify a custom rule directory or file (default: ./rules)
  -c, --rules-config <DIR>             Specify custom rule config directory (default: ./rules/config)
  -s, --sort                           Sort results before saving the file (warning: this uses much more memory!)
      --target-file-ext <FILE-EXT...>  Specify additional evtx file extensions (ex: evtx_data)
      --threads <NUMBER>               Number of threads (default: optimal number for performance)
  -y, --timestamp-check                Flag record header and event timestamps that differ by at least one second
  -V, --validate-checksums             Enable checksum validation

Filtering:
  -E, --eid-filter                      Scan only common EIDs for faster speed (./rules/config/target_event_IDs.txt)
  -A, --enable-all-rules                Enable all rules regardless of loaded evtx files (disable channel filter for rules)
  -D, --enable-deprecated-rules         Enable rules with a status of deprecated
  -n, --enable-noisy-rules              Enable rules set to noisy (./rules/config/noisy_rules.txt)
  -L, --enable-sacl-rules               Enable Sigma rules that require file or registry SACLs (use with -w)
  -u, --enable-unsupported-rules        Enable rules with a status of unsupported
  -e, --exact-level <LEVEL>             Only load rules with a specific level (informational, low, medium, high, critical)
      --exclude-category <CATEGORY...>  Do not load rules with specified logsource categories (ex: process_creation,pipe_created)
      --exclude-computer <COMPUTER...>  Do not scan specified computer names (ex: ComputerA) (ex: ComputerA,ComputerB)
      --exclude-eid <EID...>            Do not scan specific EIDs for faster speed (ex: 1) (ex: 1,4688)
      --exclude-status <STATUS...>      Do not load rules according to status (ex: experimental) (ex: stable,test)
      --exclude-tag <TAG...>            Do not load rules with specific tags (ex: sysmon)
      --include-category <CATEGORY...>  Only load rules with specified logsource categories (ex: process_creation,pipe_created)
      --include-computer <COMPUTER...>  Scan only specified computer names (ex: ComputerA) (ex: ComputerA,ComputerB)
      --include-eid <EID...>            Scan only specified EIDs for faster speed (ex: 1) (ex: 1,4688)
      --include-status <STATUS...>      Only load rules with specific status (ex: experimental) (ex: stable,test)
      --include-tag <TAG...>            Only load rules with specific tags (ex: attack.execution,attack.discovery)
  -m, --min-level <LEVEL>               Minimum level for rules to load (default: informational)
  -P, --proven-rules                    Scan with only proven rules for faster speed (./rules/config/proven_rules.txt)
  -a, --scan-all-evtx-files             Scan all evtx files regardless of loaded rules (disable channel filter for evtx files)
      --time-offset <OFFSET>            Scan recent events based on an offset (ex: 1y, 3M, 30d, 24h, 30m)
      --timeline-end <DATE>             End time of the event logs to load (ex: "2022-02-22 23:59:59 +09:00")
      --timeline-start <DATE>           Start time of the event logs to load (ex: "2020-02-22 00:00:00 +09:00")

Output:
  -b, --disable-abbreviations        Disable abbreviations
  -G, --geo-ip <MAXMIND-DB-DIR>      Add GeoIP (ASN, city, country) info to IP addresses
  -H, --html-report <FILE>           Save Results Summary details to an HTML report (ex: results.html)
  -F, --no-field-data-mapping        Disable field data mapping
      --no-pwsh-field-extraction     Disable field extraction of PowerShell classic logs
  -o, --output <FILE>                Save the timeline to a file (ex: results.csv)
  -t, --output-type <OUTPUT_FORMAT>  Output format: csv (default), json, or jsonl
  -p, --profile <PROFILE>            Specify output profile
  -R, --remove-duplicate-data        Duplicate field data will be replaced with "DUP" (sort required)
  -X, --remove-duplicate-detections  Remove duplicate detections (sort required)

Display Settings:
  -K, --no-color            Disable color output
  -N, --no-summary          Do not display Results Summary for faster speed
  -q, --quiet               Quiet mode: do not display the launch banner
  -v, --verbose             Output verbose information
  -T, --visualize-timeline  Output event frequency timeline (terminal needs to support unicode, sort required)

Time Format:
      --european-time     Output timestamp in European time format (ex: 22-02-2022 22:00:00.123 +02:00)
  -O, --iso-8601          Output timestamp in original ISO-8601 format (ex: 2022-02-22T10:10:10.1234567Z) (Always UTC)
      --rfc-2822          Output timestamp in RFC 2822 format (ex: Fri, 22 Feb 2022 22:00:00 -0600)
      --rfc-3339          Output timestamp in RFC 3339 format (ex: 2022-02-22 22:00:00.123456-06:00)
  -Z, --timezone <OFFSET>  Output timestamps with a fixed UTC offset; use quoted +HH:MM or -HH:MM (ex: "+09:00")
  -U, --utc               Output time in UTC format (default: local time)
      --us-military-time  Output timestamp in US military time format (ex: 02-22-2022 22:00:00.123 -06:00)
      --us-time           Output timestamp in US time format (ex: 02-22-2022 10:00:00.123 PM -06:00)

CSV Output:
  -M, --multiline      Separate event field information by newline characters (CSV output only)
  -S, --tab-separator  Separate event field information by tabs (CSV output only)
```

### Exemplos do comando `dfir-timeline`

* Execute o hayabusa contra um arquivo de registro de eventos do Windows com o perfil `standard` padrão:

```
hayabusa.exe dfir-timeline -f eventlog.evtx
```

* Execute o hayabusa contra o diretório sample-evtx com múltiplos arquivos de registro de eventos do Windows com o perfil verbose:

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -p verbose
```

* Exporte para um único arquivo CSV para análise posterior com LibreOffice, Timeline Explorer, Elastic Stack, etc... e inclua todas as informações de campo (Atenção: o tamanho do seu arquivo de saída se tornará muito maior com o perfil `super-verbose`!):

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -o results.csv -p super-verbose
```

* Gere a saída em JSON em vez de CSV (para análise com `jq`, etc.):

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -t json -o results.json
```

* Gere a saída em JSONL (para importar no Elastic Stack, etc.; `-t` não diferencia maiúsculas de minúsculas):

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -t JSONL -o results.jsonl
```

* Habilite o filtro EID (Event ID):

> Nota: Habilitar o filtro EID acelerará a análise em cerca de 10-15% em nossos testes, mas há a possibilidade de perder alertas.

```
hayabusa.exe dfir-timeline -E -d .\hayabusa-sample-evtx -o results.csv
```

* Execute apenas as regras do hayabusa (o padrão é executar todas as regras em `-r .\rules`):

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -r .\rules\hayabusa -o results.csv -w
```

* Execute apenas as regras do hayabusa para logs que estão habilitados por padrão no Windows:

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -r .\rules\hayabusa\builtin -o results.csv -w
```

* Execute apenas as regras do hayabusa para logs do sysmon:

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -r .\rules\hayabusa\sysmon -o results.csv -w
```

* Execute apenas as regras sigma:

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -r .\rules\sigma -o results.csv -w
```

* Habilite regras descontinuadas (aquelas com `status` marcado como `deprecated`) e regras ruidosas (aquelas cujo ID de regra está listado em `.\rules\config\noisy_rules.txt`):

> Nota: Recentemente, regras descontinuadas agora estão localizadas em um diretório separado no repositório sigma, então não são mais incluídas por padrão no Hayabusa.
> Portanto, você provavelmente não tem necessidade de habilitar regras descontinuadas.

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx --enable-noisy-rules --enable-deprecated-rules -o results.csv -w
```

* Execute apenas regras para analisar logons e gere a saída no fuso horário UTC:

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -r .\rules\hayabusa\builtin\Security\LogonLogoff\Logon -U -o results.csv -w
```

* Execute em uma máquina Windows ao vivo (requer privilégios de Administrador) e detecte apenas alertas (comportamento potencialmente malicioso):

```
hayabusa.exe dfir-timeline -l -m low
```

* Imprima informações detalhadas (útil para determinar quais arquivos demoram para processar, erros de análise, etc...):

```
hayabusa.exe dfir-timeline -d .\hayabusa-sample-evtx -v
```

* Exemplo de saída detalhada:

Carregando regras:

```
Loaded rule: rules/sigma/builtin/deprecated/proc_creation_win_susp_run_folder.yml
Loaded rule: rules/sigma/builtin/deprecated/proc_creation_win_execution_mssql_xp_cmdshell_stored_procedure.yml
Loaded rule: rules/sigma/builtin/deprecated/proc_creation_win_susp_squirrel_lolbin.yml
Loaded rule: rules/sigma/builtin/win_alert_mimikatz_keywords.yml
```

Erros durante a varredura:
```
[ERROR] Failed to parse event file.
EventFile: ../logs/Microsoft-Rdms-UI%4Operational.evtx
Error: Failed to parse record number 58471

[ERROR] Failed to parse event file.
EventFile: ../logs/Microsoft-Rdms-UI%4Operational.evtx
Error: Failed to parse record number 58470

[ERROR] Failed to parse event file.
EventFile: ../logs/Microsoft-Windows-AppxPackaging%4Operational.evtx
Error: An error occurred while trying to serialize binary xml to output.
```

* Gere a saída em um formato CSV compatível para importar no [Timesketch](https://timesketch.org/):

```
hayabusa.exe dfir-timeline -d ../hayabusa-sample-evtx --rfc-3339 -o timesketch-import.csv -p timesketch -U
```

* Modo de erro silencioso:
Por padrão, o hayabusa salvará mensagens de erro em arquivos de log de erro.
Se você não quiser salvar mensagens de erro, por favor adicione `-Q`.

### Avançado - Enriquecimento de Log com GeoIP

Você pode adicionar informações de GeoIP (organização ASN, cidade e país) aos campos SrcIP (IP de origem) e aos campos TgtIP (IP de destino) com os dados gratuitos de geolocalização GeoLite2.

Etapas:

1. Primeiro, cadastre-se em uma conta MaxMind [aqui](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data).
2. Baixe os três arquivos `.mmdb` da [página de download](https://www.maxmind.com/en/accounts/current/geoip/downloads) e salve-os em um diretório. Os nomes dos arquivos devem ser `GeoLite2-ASN.mmdb`,	`GeoLite2-City.mmdb` e `GeoLite2-Country.mmdb`.
3. Ao executar o comando `dfir-timeline`, adicione a opção `-G` seguida do diretório com os bancos de dados MaxMind.

* Com a saída CSV, as 6 colunas a seguir serão adicionalmente geradas: `SrcASN`, `SrcCity`, `SrcCountry`, `TgtASN`, `TgtCity`, `TgtCountry`.
* Com a saída JSON/JSONL, os mesmos campos `SrcASN`, `SrcCity`, `SrcCountry`, `TgtASN`, `TgtCity`, `TgtCountry` serão adicionados ao objeto `Details`, mas apenas se contiverem informações.

* Quando `SrcIP` ou `TgtIP` é localhost (`127.0.0.1`, `::1`, etc...), `SrcASN` ou `TgtASN` será gerado como `Local`.
* Quando `SrcIP` ou `TgtIP` é um endereço IP privado (`10.0.0.0/8`, `fe80::/10`, etc...), `SrcASN` ou `TgtASN` será gerado como `Private`.

#### Arquivo de configuração do GeoIP

Os nomes dos campos que contêm endereços IP de origem e destino que são consultados nos bancos de dados GeoIP são definidos em `rules/config/geoip_field_mapping.yaml`.
Você pode adicionar a esta lista se necessário.
Há também uma seção de filtro neste arquivo que determina de quais eventos extrair informações de endereço IP.

#### Atualizações automáticas dos bancos de dados GeoIP

Os bancos de dados GeoIP da MaxMind são atualizados a cada 2 semanas.
Você pode instalar a ferramenta `geoipupdate` da MaxMind [aqui](https://github.com/maxmind/geoipupdate) para atualizar automaticamente esses bancos de dados.

Etapas no macOS:

1. `brew install geoipupdate`
2. Edite `/usr/local/etc/GeoIP.conf` ou `/opt/homebrew/etc/GeoIP.conf`: Coloque seu `AccountID` e `LicenseKey` que você cria após fazer login no site da MaxMind. Certifique-se de que a linha `EditionIDs` diga `EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country`.
3. Execute `geoipupdate`.
4. Adicione `-G /usr/local/var/GeoIP` ou `-G /opt/homebrew/var/GeoIP` quando quiser adicionar informações de GeoIP.

Etapas no Windows:

1. Baixe o binário mais recente do Windows (Ex: `geoipupdate_4.10.0_windows_amd64.zip`) da página de [Releases](https://github.com/maxmind/geoipupdate/releases).
2. Edite `\ProgramData\MaxMind/GeoIPUpdate\GeoIP.conf`: Coloque seu `AccountID` e `LicenseKey` que você cria após fazer login no site da MaxMind. Certifique-se de que a linha `EditionIDs` diga `EditionIDs GeoLite2-ASN GeoLite2-City GeoLite2-Country`.
3. Execute o executável `geoipupdate`.

Etapas no Linux:

1. Instale com `sudo apt install geoip-update`.
2. Edite o arquivo de configuração com `sudo nano /etc/GeoIP.conf`.
3. Atualize os arquivos do banco de dados com `sudo geoipupdate`.
4. Adicione `-G /var/lib/GeoIP/` quando quiser adicionar informações de GeoIP.

### Avançado - Verificação do Timestamp do Cabeçalho do Registro

Cada registro de um arquivo `.evtx` armazena um timestamp no cabeçalho do registro.
Ele é separado do timestamp `TimeCreated` dos dados do evento, que o Hayabusa exibe como `Timestamp`.
Adicione `-y, --timestamp-check` para comparar os dois timestamps em cada detecção.

Os 3 campos a seguir são adicionados à saída:

* `TimestampMatch`: `Y` quando os dois timestamps estão a menos de um segundo de distância e `N` quando estão a um segundo ou mais.
* `HeaderTimestamp`: O timestamp do cabeçalho do registro, no mesmo formato de hora e fuso horário de `Timestamp`. Exibido somente quando `TimestampMatch` é `N`.
* `TimestampGap`: O timestamp do cabeçalho menos o timestamp dos dados do evento, arredondado para cima em segundos inteiros e escrito em dias, horas, minutos e segundos (ex.: `5s`, `10m`, `1h10m3s`, `3d4h`). Começa com `-` quando o timestamp do cabeçalho é anterior. Exibido somente quando `TimestampMatch` é `N`.

Exemplo:

```
hayabusa.exe dfir-timeline -d ../hayabusa-sample-evtx -w -y -o results.csv
```

Observações:

* O timestamp do cabeçalho muitas vezes não é exatamente igual ao timestamp dos dados do evento. Normalmente ele é posterior por uma fração de segundo, muitas vezes um múltiplo de 15,625 milissegundos (o intervalo padrão do timer do Windows). Por isso, diferenças menores que um segundo contam como correspondência.
* Timestamps diferentes não provam que um log foi adulterado. Em muitos logs, o timestamp do cabeçalho é posterior ao timestamp dos dados do evento e costuma ser igual ao timestamp do próximo evento do log. O último registro desse tipo de log pode ter o timestamp do cabeçalho vazio, e os 3 campos são então exibidos como `-`. Use `TimestampGap` para procurar diferenças incomuns.
* O Hayabusa compara os valores FILETIME originais com precisão de 100 ns antes de formatar os timestamps. Se um dos timestamps estiver ausente, for inválido ou tiver valor zero, os três campos exibirão `-`.
* Com a saída JSON/JSONL, `HeaderTimestamp` e `TimestampGap` são omitidos quando `TimestampMatch` é `Y`.
* Perfis personalizados permitem renomear essas colunas. Se outro campo já usar o nome de uma coluna que `-y` vai adicionar, renomeie a coluna existente antes da análise.
* Os resultados das regras `count` e das regras de correlação não são um único registro, então os 3 campos são exibidos como `-`.
* Esta opção não pode ser usada com `-J, --json-input`, porque logs JSON não têm cabeçalhos de registro.

### Arquivos de configuração do comando `dfir-timeline`

`./rules/config/channel_abbreviations.txt`: Mapeamentos de nomes de canais e suas abreviações.

`./rules/config/default_details.txt`: O arquivo de configuração para quais informações de campo padrão (campo `%Details%`) devem ser geradas se nenhuma linha `details:` for especificada em uma regra.
Isso é baseado no nome do provedor e nos IDs de eventos.

`./rules/config/eventkey_alias.txt`: Este arquivo tem os mapeamentos de aliases de nomes curtos para campos e seus nomes de campo originais mais longos.

Exemplo:
```
InstanceID,Event.UserData.UMDFHostDeviceArrivalBegin.InstanceId
IntegrityLevel,Event.EventData.IntegrityLevel
IpAddress,Event.EventData.IpAddress
```

Se um campo não estiver definido aqui, o Hayabusa verificará automaticamente o campo sob `Event.EventData`.

`./rules/config/exclude_rules.txt`: Este arquivo tem uma lista de IDs de regras que serão excluídas do uso.
Normalmente, isso ocorre porque uma regra substituiu outra ou a regra não pode ser usada de qualquer forma.
Assim como firewalls e IDSes, qualquer ferramenta baseada em assinaturas exigirá algum ajuste para se adequar ao seu ambiente, então você pode precisar excluir permanente ou temporariamente certas regras.
Você pode adicionar um ID de regra (Exemplo: `4fe151c2-ecf9-4fae-95ae-b88ec9c2fca6`) a `./rules/config/exclude_rules.txt` para ignorar qualquer regra que você não precise ou que não possa ser usada.

`./rules/config/noisy_rules.txt`: Este arquivo tem uma lista de IDs de regras que estão desabilitadas por padrão, mas podem ser habilitadas ao habilitar regras ruidosas com a opção `-n, --enable-noisy-rules`.
Essas regras são geralmente ruidosas por natureza ou devido a falsos positivos.

`./rules/config/target_event_IDs.txt`: Apenas os IDs de eventos especificados neste arquivo serão varridos se o filtro EID estiver habilitado.
Por padrão, o Hayabusa varrerá todos os eventos, mas se você quiser melhorar o desempenho, por favor use a opção `-E, --eid-filter`.
Isso geralmente resulta em uma melhoria de velocidade de 10~25%.

## Comando `level-tuning`

O comando `level-tuning` permitirá que você ajuste os níveis de alerta das regras, aumentando ou diminuindo o nível de risco conforme desejar.
Este comando usa um arquivo de configuração para sobrescrever os níveis de risco (o campo `level`) das regras na pasta `rules`.

> Atenção: toda vez que você executar o comando `update-rules`, o nível de risco será retornado ao valor original, então você precisará executar o comando `level-tuning` novamente em seguida.

```
Usage:
  hayabusa.exe level-tuning [OPTIONS]

Display Settings:
  -K, --no-color  Disable color output
  -q, --quiet     Quiet mode: do not display the launch banner

General Options:
  -f, --file <FILE>  Tune alert levels (default: ./rules/config/level_tuning.txt)
  -h, --help         Show the help menu
```

### Exemplos do comando `level-tuning`

* Uso normal: `hayabusa.exe level-tuning`
* Ajuste os níveis de alerta das regras com base no seu arquivo de configuração personalizado: `hayabusa.exe level-tuning -f ./config/level_tuning.txt`

### Arquivo de configuração do `level-tuning`

Os autores de regras do Hayabusa e do Sigma estimarão o nível de risco apropriado do alerta ao escrever suas regras.
No entanto, às vezes os níveis de risco não são consistentes e também o nível de risco real pode diferir de acordo com o seu ambiente.
A Yamato Security fornece e mantém um arquivo de configuração em `./rules/config/level_tuning.txt` que você também pode usar para ajustar suas regras.

Amostra de `./rules/config/level_tuning.txt`:

```csv
id,new_level
570ae5ec-33dc-427c-b815-db86228ad43e,informational # 'Application Uninstalled' - Originally low.
b6ce0b2f-593b-5e1c-e137-d30b2974e30e,high # 'Suspicious Double Extension File Execution' - Sysmon 1 - Originally critical
452b2159-5e6e-c494-63b9-b385d6195f58,high # 'Suspicious Double Extension File Execution' - Security 4688 - Originally critical
51ba8477-86a4-6ff0-35fa-7b7f1b1e3f83,high # 'CobaltStrike Service Installations - System' - System 7045 - Originally critical
daad2203-665f-294c-6d2f-f9272c3214f2,critical # 'Mimikatz DC Sync' - Security 4662 - Originally high
8b061ac2-31c7-659d-aa1b-36ceed1b03f1,high # 'HackTool - Rubeus Execution' - Sysmon 1 - Originally critical
be670d5c-31eb-7391-4d2e-d122c89cd5bb,high # 'HackTool - Rubeus Execution' - Security 4688 - Originally critical
```

Neste caso, o nível de risco da regra com um `id` de `570ae5ec-33dc-427c-b815-db86228ad43e` no diretório de regras terá seu `level` reescrito para `informational`.
Os níveis possíveis de definir são `critical`, `high`, `medium`, `low` e `informational`.

> Atenção: O arquivo de configuração `./rules/config/level_tuning.txt` também será atualizado para a versão mais recente no repositório hayabusa-rules toda vez que você executar `update-rules`.
> Portanto, se você fizer alterações neste arquivo, perderá essas alterações!
> Se você quiser manter um arquivo de configuração para você, então crie um arquivo de configuração em `./config/level_tuning.txt` e execute `hayabusa.exe level-tuning -f ./config/level_tuning.txt`.
> Você também pode primeiro fazer o ajuste de nível com o arquivo de configuração fornecido pela Yamato Security e depois ajustar ainda mais com seu próprio arquivo de configuração.

## Comando `list-profiles`

```
Usage:
  hayabusa.exe list-profiles [OPTIONS]

Display Settings:
  -K, --no-color  Disable color output
  -q, --quiet     Quiet mode: do not display the launch banner

General Options:
  -h, --help  Show the help menu
```

## Comando `set-default-profile`

```
Usage:
  hayabusa.exe set-default-profile [OPTIONS]

Display Settings:
  -K, --no-color  Disable color output
  -q, --quiet     Quiet mode: do not display the launch banner

General Options:
  -h, --help               Show the help menu
  -p, --profile <PROFILE>  Specify output profile
```

### Exemplos do comando `set-default-profile`

* Defina o perfil padrão como `minimal`: `hayabusa.exe set-default-profile minimal`
* Defina o perfil padrão como `super-verbose`: `hayabusa.exe set-default-profile super-verbose`

## Comando `update-rules`

O comando `update-rules` sincronizará a pasta `rules` com o [repositório github de regras do Hayabusa](https://github.com/Yamato-Security/hayabusa-rules), atualizando as regras e os arquivos de configuração.

```
Usage:
  hayabusa.exe update-rules [OPTIONS]

Display Settings:
  -K, --no-color  Disable color output
  -q, --quiet     Quiet mode: do not display the launch banner

General Options:
  -h, --help              Show the help menu
  -r, --rules <DIR/FILE>  Specify a custom rule directory or file (default: ./rules)
  -P, --proxy <URL>       Use an HTTP(S) proxy for all update requests, e.g. http://proxy.example.org:8080
      --no-proxy          Connect directly for this update, ignoring Git and environment proxy settings
```

### Exemplo do comando `update-rules`

Você normalmente apenas executará isto: `hayabusa.exe update-rules`

### Atualizar regras por um proxy

Use `-P` ou `--proxy` para que o Git, a verificação de versão e os downloads de regras e configuração da edição de resposta ao vivo usem o mesmo proxy HTTP ou HTTPS nesta execução. Use `--no-proxy` para se conectar diretamente. As opções têm prioridade sobre ajustes automáticos como `NO_PROXY` e não podem ser combinadas.

```powershell
.\hayabusa.exe update-rules -P http://proxy.example.org:8080
```

Sem essas opções, defina `HTTPS_PROXY` para solicitações HTTPS e `NO_PROXY` para os hosts com conexão direta. Configurações do Git como `http.proxy` se aplicam apenas ao Git e podem ter prioridade sobre as variáveis de ambiente. Não informe credenciais na linha de comando. Para autenticação básica, use a variável de ambiente protegida `HTTPS_PROXY`.

```powershell
$env:HTTPS_PROXY = 'http://proxy.example.org:8080'
.\hayabusa.exe update-rules
```

```bash
HTTPS_PROXY=http://proxy.example.org:8080 ./hayabusa update-rules
```

Permita acesso a `github.com` para o Git, a `raw.githubusercontent.com` para os downloads de resposta ao vivo e a `api.github.com` para a verificação opcional de versão. Se a atualização das regras ou da configuração falhar, o código de saída será diferente de zero. Uma falha apenas na verificação de versão não impede a atualização.
