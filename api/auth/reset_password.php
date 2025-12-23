<?php
require_once __DIR__ . "/../_auth.php";

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();

$token = isset($in["token"]) ? trim((string)$in["token"]) : "";
$newPassword = isset($in["new_password"]) ? (string)$in["new_password"] : "";

if ($token === "" || $newPassword === "") {
  respond(400, ["success" => false, "message" => "token and new_password are required"]);
}

if (strlen($newPassword) < 6) {
  respond(400, ["success" => false, "message" => "Password must be at least 6 characters"]);
}

$tokenHash = hash("sha256", $token);

try {
  $pdo->beginTransaction();

  // Find token
  $stmt = $pdo->prepare("
    SELECT id, user_id, expires_at
    FROM password_reset_tokens
    WHERE token_hash = ?
    LIMIT 1
  ");
  $stmt->execute([$tokenHash]);
  $row = $stmt->fetch();

  if (!$row) {
    $pdo->rollBack();
    respond(400, ["success" => false, "message" => "Invalid or expired token"]);
  }

  if (empty($row["expires_at"]) || strtotime($row["expires_at"]) < time()) {
    // remove expired token
    $pdo->prepare("DELETE FROM password_reset_tokens WHERE id = ?")
        ->execute([(int)$row["id"]]);
    $pdo->commit();
    respond(400, ["success" => false, "message" => "Token expired"]);
  }

  $userId = (int)$row["user_id"];

  // Ensure user is active
  $u = $pdo->prepare("SELECT id, is_active FROM users WHERE id = ? LIMIT 1");
  $u->execute([$userId]);
  $user = $u->fetch();
  if (!$user || (int)$user["is_active"] !== 1) {
    $pdo->rollBack();
    respond(403, ["success" => false, "message" => "Account disabled"]);
  }

  // Update password
  $hash = password_hash($newPassword, PASSWORD_BCRYPT);
  $pdo->prepare("UPDATE users SET password = ? WHERE id = ? LIMIT 1")
      ->execute([$hash, $userId]);

  // Delete token (single-use)
  $pdo->prepare("DELETE FROM password_reset_tokens WHERE id = ?")
      ->execute([(int)$row["id"]]);

  $pdo->commit();

  respond(200, ["success" => true, "message" => "Password reset successful"]);

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success" => false, "message" => "Server error"]);
}
