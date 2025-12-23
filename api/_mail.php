<?php
declare(strict_types=1);

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . "/vendor/autoload.php";

function sendPasswordSetupEmail(string $toEmail, string $toName, string $token, ?string &$error = null): bool
{
  $error = null;

  $cfgPath = __DIR__ . "/config/mail.php";
  if (!is_readable($cfgPath)) {
    $error = "Mail config not readable: api/config/mail.php";
    return false;
  }
  $cfg = require $cfgPath;

  $baseUrl = rtrim((string)($cfg["password_setup_url"] ?? ""), "/");
  if ($baseUrl === "") {
    $error = "password_setup_url missing in config/mail.php";
    return false;
  }

  $setupLink = $baseUrl . "?token=" . urlencode($token);

  $templateFile = __DIR__ . "/templates/set_password_email.html";
  if (!is_readable($templateFile)) {
    $error = "Email template not found or not readable: api/templates/set_password_email.html";
    return false;
  }

  $template = file_get_contents($templateFile);
  if ($template === false || trim($template) === "") {
    $error = "Email template is empty or cannot be read";
    return false;
  }

  $safeName = trim($toName) !== "" ? trim($toName) : "User";
  $year = date("Y");

  $html = str_replace(
    ["{{NAME}}", "{{SETUP_LINK}}", "{{YEAR}}"],
    [htmlspecialchars($safeName, ENT_QUOTES, "UTF-8"), $setupLink, $year],
    $template
  );

  $smtpHost   = (string)($cfg["smtp_host"] ?? "");
  $smtpPort   = (int)($cfg["smtp_port"] ?? 587);
  $smtpSecure = (string)($cfg["smtp_secure"] ?? "tls");
  $smtpUser   = (string)($cfg["smtp_user"] ?? "");
  $smtpPass   = (string)($cfg["smtp_pass"] ?? "");
  $fromEmail  = (string)($cfg["from_email"] ?? $smtpUser);
  $fromName   = (string)($cfg["from_name"] ?? "Exelerate");

  if ($smtpHost === "" || $smtpUser === "" || $smtpPass === "") {
    $error = "SMTP config missing in config/mail.php";
    return false;
  }

  $mail = new PHPMailer(true);

  try {
    $mail->CharSet = "UTF-8";
    $mail->isSMTP();
    $mail->Host = $smtpHost;
    $mail->SMTPAuth = true;
    $mail->Username = $smtpUser;
    $mail->Password = $smtpPass;
    $mail->SMTPSecure = $smtpSecure;
    $mail->Port = $smtpPort;

    // Safe defaults for many VPS environments
    $mail->SMTPOptions = [
      "ssl" => [
        "verify_peer" => false,
        "verify_peer_name" => false,
        "allow_self_signed" => true
      ]
    ];

    $mail->setFrom($fromEmail, $fromName);
    $mail->addAddress($toEmail, $safeName);

    $mail->isHTML(true);
    $mail->Subject = "Set your password | Exelerate";
    $mail->Body    = $html;
    $mail->AltBody =
      "Hello $safeName,\n\n" .
      "Set your password using this link:\n$setupLink\n\n" .
      "This link expires in 24 hours.\n\n" .
      "Thanks,\nExelerate";

    $mail->send();
    return true;

  } catch (Exception $e) {
    $error = $mail->ErrorInfo ?: $e->getMessage();
    return false;
  }
}
