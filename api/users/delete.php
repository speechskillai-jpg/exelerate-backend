<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator", "principal", "teacher"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();

if (empty($in["user_id"])) {
  respond(400, ["success" => false, "message" => "Missing field: user_id"]);
}

$targetId = (int)$in["user_id"];

// Prevent self-delete
if ((int)$actor["id"] === $targetId) {
  respond(400, ["success" => false, "message" => "You cannot delete your own account"]);
}

// Fetch target user (only active users)
$stmt = $pdo->prepare("
  SELECT id, role, organisation_id, class
  FROM users
  WHERE id = ? AND is_active = 1
  LIMIT 1
");
$stmt->execute([$targetId]);
$target = $stmt->fetch();

if (!$target) {
  respond(404, ["success" => false, "message" => "User not found or already deleted"]);
}

$actorRole = $actor["role"];
$targetRole = $target["role"];

/* -----------------------------------
   ORGANISATION SCOPE
----------------------------------- */
if ($actorRole !== "administrator") {
  if ((int)$actor["organisation_id"] !== (int)$target["organisation_id"]) {
    respond(403, ["success" => false, "message" => "Forbidden"]);
  }
}

/* -----------------------------------
   PERMISSION RULES
----------------------------------- */

// Teacher → only students of own class
if ($actorRole === "teacher") {

  if ($targetRole !== "student") {
    respond(403, ["success" => false, "message" => "Teachers can delete students only"]);
  }

  $teacherClasses = json_decode($actor["class"] ?? "[]", true) ?: [];
  $studentClasses = json_decode($target["class"] ?? "[]", true) ?: [];

  $allowed = false;
  foreach ($studentClasses as $c) {
    if (in_array($c, $teacherClasses, true)) {
      $allowed = true;
      break;
    }
  }

  if (!$allowed) {
    respond(403, ["success" => false, "message" => "You can delete only your class students"]);
  }
}

// Principal → cannot delete administrator or principal
if ($actorRole === "principal") {
  if (in_array($targetRole, ["administrator", "principal"], true)) {
    respond(403, ["success" => false, "message" => "Principal cannot delete this role"]);
  }
}

/* -----------------------------------
   SOFT DELETE
----------------------------------- */
try {
  $pdo->beginTransaction();

  // Revoke tokens
  $pdo->prepare("DELETE FROM api_tokens WHERE user_id = ?")->execute([$targetId]);
  $pdo->prepare("DELETE FROM password_setup_tokens WHERE user_id = ?")->execute([$targetId]);

  // Soft delete user
  $pdo->prepare("
    UPDATE users SET is_active = 0 WHERE id = ?
  ")->execute([$targetId]);

  $pdo->commit();

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success" => false, "message" => "Failed to delete user"]);
}

respond(200, [
  "success" => true,
  "message" => "User deleted successfully (soft delete)",
  "data" => [
    "user_id" => $targetId
  ]
]);
