<?php
require_once __DIR__ . "/../_auth.php";
require_once __DIR__ . "/../_mail.php";

$user = requireAuth($pdo);
requireRole($user, ["administrator", "principal", "teacher"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();

if (empty($in["email"])) {
  respond(400, ["success" => false, "message" => "Missing field: email"]);
}

$email = trim($in["email"]);
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(400, ["success" => false, "message" => "Invalid email format"]);
}

try {
  // Find the user by email
  $stmt = $pdo->prepare("
    SELECT id, first_name, last_name, email, organisation_id
    FROM users
    WHERE email = ?
    LIMIT 1
  ");
  $stmt->execute([$email]);
  $target = $stmt->fetch();

  if (!$target) {
    respond(404, ["success" => false, "message" => "User not found"]);
  }

  // Organisation scope check:
  // - Admin can resend to anyone
  // - Principal/Teacher can resend only within their organisation
  if ($user["role"] !== "administrator") {
    if ($user["organisation_id"] === null) {
      respond(403, ["success" => false, "message" => "Forbidden"]);
    }
    if ((int)$target["organisation_id"] !== (int)$user["organisation_id"]) {
      respond(403, ["success" => false, "message" => "Forbidden"]);
    }
  }

  $targetUserId = (int)$target["id"];
  $fullName = trim(($target["first_name"] ?? "") . " " . ($target["last_name"] ?? ""));
  if ($fullName === "") $fullName = "User";

  // Create a fresh token (and remove old ones)
  $pdo->beginTransaction();

  $del = $pdo->prepare("DELETE FROM password_setup_tokens WHERE user_id = ?");
  $del->execute([$targetUserId]);

  $token = bin2hex(random_bytes(32));
  $tokenHash = hashToken($token);
  $expiresAt = date("Y-m-d H:i:s", time() + 3600 * 24); // 24 hours

  $ins = $pdo->prepare("
    INSERT INTO password_setup_tokens (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  ");
  $ins->execute([$targetUserId, $tokenHash, $expiresAt]);

  $pdo->commit();

  // Send email AFTER commit
  $sent = sendPasswordSetupEmail($email, $fullName, $token);

  if (!$sent) {
    respond(500, ["success" => false, "message" => "Email failed to send"]);
  }

  respond(200, [
    "success" => true,
    "message" => "Password setup email resent successfully",
    "data" => [
      "email" => $email,
      "expires_at" => $expiresAt
    ]
  ]);

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success" => false, "message" => "Server error"]);
}
