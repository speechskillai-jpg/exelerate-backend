<?php
require_once __DIR__ . "/../_auth.php";
require_once __DIR__ . "/../_mail.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator", "principal", "teacher"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success" => false, "message" => "Method not allowed"]);
}

$in = readJsonBody();

$required = ["email", "first_name", "last_name", "role"];
foreach ($required as $f) {
  if (empty($in[$f])) {
    respond(400, ["success" => false, "message" => "Missing field: $f"]);
  }
}

$email = trim($in["email"]);
$first = trim($in["first_name"]);
$last  = trim($in["last_name"]);
$role  = strtolower(trim($in["role"]));

$allowedRoles = ["administrator", "principal", "teacher", "student"];

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
  respond(400, ["success" => false, "message" => "Invalid email"]);
}

if (!in_array($role, $allowedRoles, true)) {
  respond(400, ["success" => false, "message" => "Invalid role"]);
}

/* -----------------------------------
   ROLE PERMISSION RULES
----------------------------------- */

$actorRole = $actor["role"];

// ADMIN
if ($actorRole === "administrator") {
  // admin can create any role
  $organisationId = $in["organisation_id"] ?? null;

  if ($organisationId !== null) {
    $chk = $pdo->prepare("SELECT id FROM organisation_licenses WHERE id = ? LIMIT 1");
    $chk->execute([(int)$organisationId]);
    if (!$chk->fetch()) {
      respond(400, ["success" => false, "message" => "Invalid organisation_id"]);
    }
  }
}

// PRINCIPAL
elseif ($actorRole === "principal") {

  if (in_array($role, ["administrator", "principal"], true)) {
    respond(403, ["success" => false, "message" => "Principal cannot create administrator or principal"]);
  }
  
  if ($actorRole === "principal" && $targetRole === "principal") {
  respond(403, ["success" => false, "message" => "Principal cannot update another principal"]);
}

  if ($actor["organisation_id"] === null) {
    respond(400, ["success" => false, "message" => "Your account has no organisation_id"]);
  }

  $organisationId = (int)$actor["organisation_id"];
}

// TEACHER
elseif ($actorRole === "teacher") {

  if ($role !== "student") {
    respond(403, ["success" => false, "message" => "Teacher can create students only"]);
  }

  if ($actor["organisation_id"] === null) {
    respond(400, ["success" => false, "message" => "Your account has no organisation_id"]);
  }

  $organisationId = (int)$actor["organisation_id"];
}

// STUDENT (never reaches here due to requireRole)

/* -----------------------------------
   CLASS RULES
----------------------------------- */

$classJson = null;

// Teacher creating student → force class
if ($actorRole === "teacher") {

  $teacherClasses = json_decode($actor["class"] ?? "[]", true);
  if (!is_array($teacherClasses) || empty($teacherClasses)) {
    respond(403, ["success" => false, "message" => "Teacher has no assigned class"]);
  }

  // Student is forced into teacher's class(es)
  $classJson = json_encode($teacherClasses, JSON_UNESCAPED_UNICODE);
}

// Principal / Admin
elseif (isset($in["class"])) {

  if (!is_array($in["class"])) {
    respond(400, ["success" => false, "message" => "class must be an array"]);
  }

  $classJson = json_encode($in["class"], JSON_UNESCAPED_UNICODE);
}

/* -----------------------------------
   DUPLICATE EMAIL CHECK
----------------------------------- */

$chkEmail = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
$chkEmail->execute([$email]);
if ($chkEmail->fetch()) {
  respond(409, ["success" => false, "message" => "Email already exists"]);
}

/* -----------------------------------
   CREATE USER + TOKEN
----------------------------------- */

try {
  $pdo->beginTransaction();

  $stmt = $pdo->prepare("
    INSERT INTO users
      (first_name, last_name, email, password, role, class, organisation_id)
    VALUES
      (?, ?, ?, NULL, ?, ?, ?)
  ");
  $stmt->execute([
    $first,
    $last,
    $email,
    $role,
    $classJson,
    $organisationId
  ]);

  $userId = (int)$pdo->lastInsertId();

  // Password setup token
  $token = bin2hex(random_bytes(32));
  $tokenHash = hashToken($token);
  $expiresAt = date("Y-m-d H:i:s", time() + 3600 * 24);

  $pdo->prepare("
    INSERT INTO password_setup_tokens (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  ")->execute([$userId, $tokenHash, $expiresAt]);

  $pdo->commit();

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success" => false, "message" => "Failed to create user"]);
}

/* -----------------------------------
   SEND EMAIL
----------------------------------- */

$fullName = trim("$first $last");
if ($fullName === "") $fullName = "User";

$emailSent = sendPasswordSetupEmail($email, $fullName, $token);

/* -----------------------------------
   RESPONSE
----------------------------------- */

respond(201, [
  "success" => true,
  "message" => "User created successfully",
  "data" => [
    "user_id" => $userId,
    "role" => $role,
    "organisation_id" => $organisationId,
    "email_sent" => $emailSent
  ]
]);
