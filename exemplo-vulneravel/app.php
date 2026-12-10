<?php
eval($_REQUEST['codigo']);
$dados = unserialize($_COOKIE['sessao']);
shell_exec('ls ' . $_GET['dir']);
include $pagina;
$hash = md5($senha);
phpinfo();
