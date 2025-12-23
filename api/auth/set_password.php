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

$tokenHash = hashToken($token);

try {
  $pdo->beginTransaction();

  // Find token
  $stmt = $pdo->prepare("
    SELECT id, user_id, expires_at
    FROM password_setup_tokens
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
    // delete expired token
    $del = $pdo->prepare("DELETE FROM password_setup_tokens WHERE id = ?");
    $del->execute([(int)$row["id"]]);

    $pdo->commit();
    respond(400, ["success" => false, "message" => "Token expired"]);
  }

  $userId = (int)$row["user_id"];
  $hash = password_hash($newPassword, PASSWORD_BCRYPT);

  // Set password
  $up = $pdo->prepare("UPDATE users SET password = ? WHERE id = ? LIMIT 1");
  $up->execute([$hash, $userId]);

  // Remove token so it can't be reused
  $del = $pdo->prepare("DELETE FROM password_setup_tokens WHERE id = ?");
  $del->execute([(int)$row["id"]]);

  $pdo->commit();

  respond(200, ["success" => true, "message" => "Password set successfully"]);

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success" => false, "message" => "Server error"]);
}
