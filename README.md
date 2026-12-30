# ArmorW

Hardening customizado para Windows, com base no CIS, em um script só. Ele mostra como a máquina está, diz o que pode quebrar, aplica o que você escolher e desfaz se algo der errado.

> [!WARNING]
> **Em homologação.** O ArmorW ainda está em testes, e o uso em produção não foi validado. Rode primeiro em uma máquina de teste, com snapshot.

## Impacto, não gravidade

Cada controle tem um nível de **impacto**: o risco de quebrar algo ao aplicar. Comece pelo baixo e suba um nível por vez.

| Impacto | No comando | O que esperar |
|---|---|---|
| Baixo | `Low` | Ninguém nota |
| Médio | `Medium` | Alguém pode reclamar de um hábito que mudou |
| Alto | `High` | Pode parar um serviço ou um acesso antigo |
| Crítico | `Critical` | Pode cortar a rede, o login ou o domínio |

## Como usar

Abra o PowerShell como administrador e cole. Isto baixa a versão mais nova para `C:\armor` e já abre o script:

```powershell
mkdir C:\armor -Force | Out-Null
irm https://raw.githubusercontent.com/boliveiras/ArmorW/main/ArmorW.ps1 -OutFile C:\armor\ArmorW.ps1
powershell.exe -ExecutionPolicy Bypass -File C:\armor\ArmorW.ps1
```

O atalho `irm | iex` não funciona aqui: o script precisa estar salvo em um arquivo.

A máquina não acessa o GitHub? Baixe o [`ArmorW.ps1`](ArmorW.ps1) em outra, copie e rode na pasta dele:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\ArmorW.ps1
```

Ele abre um menu. Você escolhe a ação, o nível e, na hora de aplicar, marca os controles com as setas e o espaço. A ordem que recomendo:

1. **Check**: a foto de hoje, com a porcentagem de adesão à baseline. Só lê.
2. **Analyze**: procura quem usa o que vai mudar e sugere o que deixar de fora. Só lê.
3. **Simulate**: cada valor atual e o novo, sem mudar nada.
4. **Apply**: faz o backup e muda só o que está pendente. Reinicie e use a máquina por alguns dias.
5. **Restore**: volta ao que era. Teste a volta antes de precisar dela.

Antes de aplicar, crie um ponto de restauração do Windows. O script lembra você disso e mostra o comando.

## Para automatizar

Depois que você marca os controles no menu, o script mostra a mesma escolha em um comando só, pronto para o ManageEngine, o Ansible ou uma tarefa agendada:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\ArmorW.ps1 -Action Apply -Level Low,Medium -Exclude 9.1.4 -Silent
```

Com `-Silent` ele não pergunta nada, responde uma linha de JSON e termina com `0` (certo), `1` (algum controle falhou) ou `2` (falta requisito ou o parâmetro está errado). Usar `-Silent` ou `-Yes` vale como aceite do aviso de responsabilidade. Nível crítico e `-Full` pedem também `-AcceptRisk`.

Se a automação baixa o script do GitHub, troque `main` no endereço pelo código do commit que você testou. Assim uma versão nova não entra sem você saber.

`Get-Help .\ArmorW.ps1 -Full` explica todos os parâmetros.

## O que ele gera

Tudo fica em `C:\Temp\Hardening`:

- **Um relatório em Excel por execução**, com a data no nome. O do Check mostra como a máquina está. O do Apply compara como estava com como ficou, por exemplo: "subiu de 61,0% para 83,5%".
- **O backup** de cada aplicação, em uma pasta com a data.
- **O `execution.log`**, em formato syslog (RFC 5424). Cada erro traz um código, o motivo e o que fazer.
- **Um modelo de GPO em XML, se você quiser** (`-ExportGpo`, ou responda sim no menu). É um guia com o caminho, o nome e o valor de cada política escolhida, para criar a GPO no AD do seu jeito. O AD não importa esse arquivo direto.

Relatórios e logs têm nome de máquina e contas. Não publique.

## Sistemas

| Sistema | Controles |
|---|---|
| Windows 11 | 373 |
| Windows Server 2022, servidor membro | 299 |
| Windows Server 2019, servidor membro | 296 |
| Windows Server 2019, controlador de domínio | 293 |
| Windows Server 2016, servidor membro | 321 |
| Windows Server 2012 R2, servidor membro | 288 |

O script reconhece o sistema sozinho e para se não houver controles para ele. Além desses, traz alguns controles próprios (`P.x`), como o registro completo do PowerShell, que não entram na conta da adesão.

Precisa do PowerShell 5.1 e funciona também em Constrained Language Mode. As mensagens saem em português ou inglês, conforme o Windows.

Até agora, só o Windows 11 foi testado em máquina de verdade. Nos servidores, os testes foram simulados.

## O que não volta com o Restore

- **Itens com trava UEFI**, como LSASS protegido, VBS e Credential Guard. É preciso seguir o processo da Microsoft, na frente da máquina.
- **Senhas trocadas** por causa da política nova.
- **Um AD danificado.** No controlador de domínio, faça antes um backup do estado do sistema.

## Responsabilidade

Aplicar estes controles sem os devidos testes é por conta e risco de quem executa. Os autores e colaboradores não se responsabilizam por nenhum problema causado pela aplicação, como falha, parada de serviço, perda de acesso ou perda de dados.

O CIS é a base, não o espelho: valores, impacto e textos foram ajustados aqui. Este projeto é independente, sem certificação nem apoio do CIS. O número dos controles serve para você comparar com o seu scanner.

## Contribuir

Faça um fork e abra um pull request, ou conte em uma issue o que quebrou na sua máquina. Só não anexe relatório nem log: eles mostram nomes, contas e falhas do ambiente.

Usa Linux? Veja o [ArmorL](https://github.com/boliveiras/ArmorL).

## Licença

MIT: use, copie, mude e distribua, inclusive em projeto comercial, mantendo o aviso abaixo.

<details>
<summary>Texto da licença</summary>

MIT License

Copyright (c) 2026 Bruno Santos

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

</details>
