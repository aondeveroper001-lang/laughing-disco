$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{f4e1897c-bb5d-5668-f1d8-040f4d8dd344}'
$m = (Get-ItemProperty -Path $k).Manifest
[xml]$x = $m
$ns = New-Object Xml.XmlNamespaceManager($x.NameTable); $ns.AddNamespace('t','http://schemas.microsoft.com/win/2004/08/events/event')
foreach ($kw in $x.SelectNodes('//provider/keywords/keyword', $ns)) { '{0,-40} {1}' -f $kw.value, $kw.name }
'--- tasks ---'
foreach ($t in $x.SelectNodes('//provider/tasks/task', $ns)) { '{0,-6} {1}' -f $t.value, $t.name }
'--- events with task=13 ---'
foreach ($e in $x.SelectNodes('//event', $ns)) { if ($e.task -eq '13' -or $e.task -eq '0xd') { 'id={0} ver={1} task={2} opcode={3} kw={4} tpl={5}' -f $e.eventID.'#text', $e.version, $e.task, $e.opcode, $e.keywords, $e.template.'#text' } }
