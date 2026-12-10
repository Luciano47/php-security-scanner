<?php
$pdo = new PDO('sqlite::memory:');
$stmt = $pdo->prepare('SELECT * FROM users WHERE email = ?');
$stmt->execute([$_POST['email']]);
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
echo htmlspecialchars($_GET['busca'], ENT_QUOTES, 'UTF-8');
