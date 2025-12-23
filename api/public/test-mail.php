<?php
require_once __DIR__ . "/../_mail.php";

$error = null;
$ok = sendPasswordSetupEmail(
  "kavyasurabhan@gmail.com",
  "Test User",
  bin2hex(random_bytes(32)),
  $error
);

header("Content-Type: application/json");
echo json_encode([
  "success" => $ok,
  "error" => $error
]);
