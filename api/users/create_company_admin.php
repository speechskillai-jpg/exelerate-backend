<?php
require_once __DIR__ . "/../_auth.php";
require_once __DIR__ . "/../_mail.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$in = readJsonBody();

$required = ["organisation_id", "email", "first_name", "last_name"];
foreach ($required as $f) {
  if (empty($in[$f])) respond(400, ["success"=>false, "message"=>"Missing field: $f"]);
}

$organisationId = (int)$in["organisation_id"];
$email = trim((string)$in["email"]);
$first = trim((string)$in["first_name"]);
$last  = trim((string)$in["last_name"]);

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(400, ["success"=>false, "message"=>"Invalid email"]);
}

// Ensure organisation exists
$chkOrg = $pdo->prepare("SELECT id FROM organisation_licenses WHERE id = ? LIMIT 1");
$chkOrg->execute([$organisationId]);
if (!$chkOrg->fetch()) {
  respond(400, ["success"=>false, "message"=>"Invalid organisation_id"]);
}

// Prevent duplicate email
$chk = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
$chk->execute([$email]);
if ($chk->fetch()) {
  respond(409, ["success"=>false, "message"=>"Email already exists"]);
}

try {
  $pdo->beginTransaction();

  // Create principal (password NULL until set)
  $ins = $pdo->prepare("
    INSERT INTO users (first_name, last_name, email, password, role, organisation_id, is_active)
    VALUES (?, ?, ?, NULL, 'principal', ?, 1)
  ");
  $ins->execute([$first, $last, $email, $organisationId]);
  $userId = (int)$pdo->lastInsertId();

  // Create password setup token (24h)
  $token = bin2hex(random_bytes(32));
  $tokenHash = hashToken($token);
  $expiresAt = date("Y-m-d H:i:s", time() + 86400);

  $t = $pdo->prepare("
    INSERT INTO password_setup_tokens (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  ");
  $t->execute([$userId, $tokenHash, $expiresAt]);

  $pdo->commit();

  // Send email AFTER commit
  $mailError = null;
  $sent = sendPasswordSetupEmail($email, $first . " " . $last, $token, $mailError);

  respond(201, [
    "success" => true,
    "message" => $sent
      ? "Company admin created. Password setup email sent."
      : "Company admin created, but email sending failed.",
    "data" => [
      "principal_user_id" => $userId,
      "organisation_id" => $organisationId,
      "email_sent" => $sent,
      "email_error" => $sent ? null : $mailError
    ]
  ]);

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success"=>false, "message"=>"Server error"]);
}
