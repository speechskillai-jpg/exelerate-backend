<?php

//file_put_contents(__DIR__ . "/../mail_debug.log", "Forgot password hit\n", FILE_APPEND);

require_once __DIR__ . "/../_auth.php";

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

function mailLog(string $msg): void {
  $logFile = __DIR__ . "/../mail_debug.log"; // /api/mail_debug.log
  $line = "[" . date("Y-m-d H:i:s") . "] " . $msg . PHP_EOL;
  @file_put_contents($logFile, $line, FILE_APPEND);
}

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();
$email = isset($in["email"]) ? trim((string)$in["email"]) : "";

// ✅ Generic response (security-safe)
$genericResponse = [
  "success" => true,
  "message" => "If the email exists, a reset link has been sent."
];

if ($email === "" || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(200, $genericResponse);
}

// Fetch user (active + password already set)
$stmt = $pdo->prepare("
  SELECT id, first_name, last_name, email, password, is_active
  FROM users
  WHERE email = ?
  LIMIT 1
");
$stmt->execute([$email]);
$user = $stmt->fetch();

if (!$user) {
  mailLog("ForgotPassword: Email not found: $email");
  respond(200, $genericResponse);
}

if ((int)$user["is_active"] !== 1) {
  mailLog("ForgotPassword: Account disabled: $email");
  respond(200, $genericResponse);
}

if (empty($user["password"])) {
  mailLog("ForgotPassword: Password not set yet (use onboarding): $email");
  respond(200, $genericResponse);
}

$userId = (int)$user["id"];
$fullName = trim(($user["first_name"] ?? "") . " " . ($user["last_name"] ?? ""));
if ($fullName === "") $fullName = "User";

// Generate token
$token = bin2hex(random_bytes(32));
$tokenHash = hash("sha256", $token);
$expiresAt = date("Y-m-d H:i:s", time() + 3600); // 1 hour

try {
  $pdo->beginTransaction();

  // Remove old tokens
  $pdo->prepare("DELETE FROM password_reset_tokens WHERE user_id = ?")
      ->execute([$userId]);

  // Insert new token
  $pdo->prepare("
    INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  ")->execute([$userId, $tokenHash, $expiresAt]);

  $pdo->commit();

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  mailLog("ForgotPassword DB error for $email: " . $e->getMessage());
  respond(200, $genericResponse);
}

// Send email
try {
  $cfgPath = __DIR__ . "/../config/mail.php";
  if (!is_readable($cfgPath)) {
    mailLog("ForgotPassword: mail.php not readable");
    respond(200, $genericResponse);
  }
  $cfg = require $cfgPath;

  require_once __DIR__ . "/../vendor/autoload.php";

  $smtpHost   = (string)($cfg["smtp_host"] ?? "");
  $smtpPort   = (int)($cfg["smtp_port"] ?? 587);
  $smtpSecure = (string)($cfg["smtp_secure"] ?? "tls");
  $smtpUser   = (string)($cfg["smtp_user"] ?? "");
  $smtpPass   = (string)($cfg["smtp_pass"] ?? "");
  $fromEmail  = (string)($cfg["from_email"] ?? $smtpUser);
  $fromName   = (string)($cfg["from_name"] ?? "Exelerate");

  if ($smtpHost === "" || $smtpUser === "" || $smtpPass === "") {
    mailLog("ForgotPassword: SMTP config missing");
    respond(200, $genericResponse);
  }

  // ✅ Correct reset link
  $resetBase = rtrim((string)($cfg["reset_password_url"] ?? ""), "/");
  if ($resetBase === "") {
    mailLog("ForgotPassword: reset_password_url missing in config/mail.php");
    respond(200, $genericResponse);
  }
  $resetLink = $resetBase . "?token=" . urlencode($token);

  // Template
  $templatePath = __DIR__ . "/../templates/reset_password_email.html";
  if (!is_readable($templatePath)) {
    mailLog("ForgotPassword: reset_password_email.html not readable");
    respond(200, $genericResponse);
  }

  $html = file_get_contents($templatePath);
  if ($html === false || trim($html) === "") {
    mailLog("ForgotPassword: email template empty");
    respond(200, $genericResponse);
  }

  $html = str_replace(
    ["{{NAME}}", "{{RESET_LINK}}", "{{YEAR}}"],
    [htmlspecialchars($fullName, ENT_QUOTES, "UTF-8"), $resetLink, date("Y")],
    $html
  );

  $mail = new PHPMailer(true);
  $mail->CharSet = "UTF-8";
  $mail->isSMTP();
  $mail->Host = $smtpHost;
  $mail->SMTPAuth = true;
  $mail->Username = $smtpUser;
  $mail->Password = $smtpPass;
  $mail->SMTPSecure = $smtpSecure;
  $mail->Port = $smtpPort;

  $mail->SMTPOptions = [
    "ssl" => [
      "verify_peer" => false,
      "verify_peer_name" => false,
      "allow_self_signed" => true
    ]
  ];

  // 🔍 TEMP DEBUG → writes SMTP conversation to php error log
  // $mail->SMTPDebug = 2;
  // $mail->Debugoutput = 'error_log';

  $mail->setFrom($fromEmail, $fromName);
  $mail->addAddress($email, $fullName);
  $mail->isHTML(true);
  $mail->Subject = "Reset your password | Exelerate";
  $mail->Body = $html;
  $mail->AltBody = "Reset your password using this link: $resetLink";

  $mail->send();

  mailLog("ForgotPassword: Mail sent OK to $email");

} catch (Exception $e) {
  mailLog("ForgotPassword: Mail failed to $email: " . $e->getMessage());
  respond(200, $genericResponse);
}

respond(200, $genericResponse);
