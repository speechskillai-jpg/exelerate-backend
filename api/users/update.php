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
$allowedRoles = ["administrator", "principal", "teacher", "student"];

// Fetch target user (active or inactive? your choice; keeping all)
$stmt = $pdo->prepare("
  SELECT id, first_name, last_name, email, role, class, organisation_id, is_active
  FROM users
  WHERE id = ?
  LIMIT 1
");
$stmt->execute([$targetId]);
$target = $stmt->fetch();

if (!$target) {
  respond(404, ["success" => false, "message" => "User not found"]);
}

/* -------------------------
   ORGANISATION CHECK
------------------------- */
if ($actor["role"] !== "administrator") {
  if ((int)$actor["organisation_id"] !== (int)$target["organisation_id"]) {
    respond(403, ["success" => false, "message" => "Forbidden"]);
  }
}

/* -------------------------
   ROLE-BASED PERMISSIONS
------------------------- */
$actorRole  = $actor["role"];
$targetRole = $target["role"];

// TEACHER rules
if ($actorRole === "teacher") {

  // Teacher can ONLY manage students
  if ($targetRole !== "student") {
    respond(403, ["success" => false, "message" => "Teachers can manage students only"]);
  }

  // Teacher can ONLY manage students in her class(es)
  $teacherClasses = json_decode($actor["class"] ?? "[]", true) ?: [];
  $studentClasses = json_decode($target["class"] ?? "[]", true) ?: [];

  if (empty($teacherClasses) || empty($studentClasses)) {
    respond(403, ["success" => false, "message" => "Class mismatch"]);
  }

  $allowed = false;
  foreach ($studentClasses as $c) {
    if (in_array($c, $teacherClasses, true)) {
      $allowed = true;
      break;
    }
  }

  if (!$allowed) {
    respond(403, ["success" => false, "message" => "You can manage only your own class students"]);
  }
}

// PRINCIPAL rules
if ($actorRole === "principal") {

  // Principal cannot manage administrators
  if ($targetRole === "administrator") {
    respond(403, ["success" => false, "message" => "Principal cannot manage administrators"]);
  }

  // ✅ IMPORTANT: principal cannot manage another principal
  if ($targetRole === "principal") {
    respond(403, ["success" => false, "message" => "Principal cannot manage another principal"]);
  }
}

/* -------------------------
   BUILD UPDATE FIELDS
------------------------- */
$fields = [];
$params = [];

// first_name
if (array_key_exists("first_name", $in)) {
  $fields[] = "first_name = ?";
  $params[] = trim((string)$in["first_name"]);
}

// last_name
if (array_key_exists("last_name", $in)) {
  $fields[] = "last_name = ?";
  $params[] = trim((string)$in["last_name"]);
}

// email
if (array_key_exists("email", $in)) {
  $email = trim((string)$in["email"]);
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    respond(400, ["success" => false, "message" => "Invalid email"]);
  }

  $chk = $pdo->prepare("SELECT id FROM users WHERE email = ? AND id <> ? LIMIT 1");
  $chk->execute([$email, $targetId]);
  if ($chk->fetch()) {
    respond(409, ["success" => false, "message" => "Email already exists"]);
  }

  $fields[] = "email = ?";
  $params[] = $email;
}

// role (admin or principal only)
if (array_key_exists("role", $in)) {
  $newRole = strtolower(trim((string)$in["role"]));

  if (!in_array($newRole, $allowedRoles, true)) {
    respond(400, ["success" => false, "message" => "Invalid role"]);
  }

  // Only admin/principal can change roles
  if (!in_array($actorRole, ["administrator", "principal"], true)) {
    respond(403, ["success" => false, "message" => "Not allowed to change role"]);
  }

  // Only admin can assign administrator
  if ($newRole === "administrator" && $actorRole !== "administrator") {
    respond(403, ["success" => false, "message" => "Only administrator can assign administrator"]);
  }

  // Principal cannot set principal (prevents creating another principal via role change)
  if ($actorRole === "principal" && $newRole === "principal") {
    respond(403, ["success" => false, "message" => "Principal cannot assign principal role"]);
  }

  $fields[] = "role = ?";
  $params[] = $newRole;
}

// class update
if (array_key_exists("class", $in)) {

  if ($actorRole === "teacher") {
    respond(403, ["success" => false, "message" => "Teachers cannot change class"]);
  }

  if (!is_array($in["class"])) {
    respond(400, ["success" => false, "message" => "class must be an array"]);
  }

  // ✅ Normalize class list: trim, remove empty, unique
  $clean = [];
  foreach ($in["class"] as $c) {
    $v = trim((string)$c);
    if ($v !== "") $clean[] = $v;
  }
  $clean = array_values(array_unique($clean));

  $fields[] = "class = ?";
  $params[] = json_encode($clean, JSON_UNESCAPED_UNICODE);
}

if (empty($fields)) {
  respond(400, ["success" => false, "message" => "No fields to update"]);
}

// Execute update
$params[] = $targetId;
$sql = "UPDATE users SET " . implode(", ", $fields) . " WHERE id = ?";
$pdo->prepare($sql)->execute($params);

respond(200, [
  "success" => true,
  "message" => "User updated successfully",
  "data" => [
    "user_id" => $targetId
  ]
]);
