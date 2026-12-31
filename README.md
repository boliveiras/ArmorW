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

1. **Check**: mede a adesão à baseline e salva o backup da máquina como ela está. É a garantia de que dá para voltar.
2. **Analyze**: mostra o valor de hoje e o novo de cada controle, procura quem usa o que vai mudar e sugere o que deixar de fora. Não muda nada.
3. **Apply**: aplica o que você escolheu. Reinicie e use a máquina por alguns dias.
4. **Restore**: volta a máquina para o Check. Teste a volta antes de precisar dela.

O Apply não cria backup, ele usa o do Check. Se você esquecer o Check, ele salva um antes de mudar qualquer coisa e avisa.

Antes de aplicar, crie um ponto de restauração do Windows. O script lembra você disso e mostra o comando.

### Um nível por vez

O Restore volta para um Check e desfaz tudo o que foi aplicado depois dele. Para poder desfazer só o último nível, rode um Check antes de cada um:

```
Check → Apply baixo → reinicia → Check → Apply médio → reinicia → Check
```

Assim, se o médio der problema, o Restore tira só o médio e o baixo continua. Sem o Check do meio, os dois saem juntos.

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

- **Um relatório em Excel por dia**, com a máquina e a data no nome: `MAQUINA-30-12-2026.xlsx`. Cada execução entra no mesmo arquivo, com a hora, o que foi feito e como a adesão mudou, por exemplo: "7,1% → 28,6%". Se ele estiver aberto no Excel, o script avisa e atualiza na próxima execução. Nada se perde.
- **O backup** de cada Check, em uma pasta com a data e a hora.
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

Alguns controles são por usuário, como os de notificação na tela de bloqueio. Eles valem para quem está com sessão aberta na hora do Apply. O Restore devolve os valores mesmo de quem já saiu.

No Windows 11 Home, parte das políticas pode não ter efeito. O ArmorW confere o valor gravado, então a proteção real pode ser menor que a adesão. Ele avisa quando a máquina é Home.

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
