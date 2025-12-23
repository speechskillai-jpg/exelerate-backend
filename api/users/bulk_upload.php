<?php
require_once __DIR__ . "/../_auth.php";
require_once __DIR__ . "/../_mail.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator", "principal", "teacher"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

if (!isset($_FILES["file"]) || $_FILES["file"]["error"] !== UPLOAD_ERR_OK) {
  respond(400, ["success"=>false, "message"=>"CSV file is required (field name: file)"]);
}

$tmp = $_FILES["file"]["tmp_name"];
$handle = fopen($tmp, "r");
if (!$handle) {
  respond(500, ["success"=>false, "message"=>"Failed to read CSV"]);
}

/* ---------------- HEADER ---------------- */

$header = fgetcsv($handle);
if (!$header) {
  fclose($handle);
  respond(400, ["success"=>false, "message"=>"CSV is empty"]);
}

$header = array_map(fn($h) => strtolower(trim($h)), $header);
$idx = array_flip($header);

$requiredCols = ["email", "first_name", "last_name", "role"];
foreach ($requiredCols as $c) {
  if (!isset($idx[$c])) {
    fclose($handle);
    respond(400, ["success"=>false, "message"=>"Missing required column: $c"]);
  }
}

/* ---------------- ACTOR CONTEXT ---------------- */

$actorRole = $actor["role"];
$actorOrg  = $actor["organisation_id"];

if ($actorRole !== "administrator" && $actorOrg === null) {
  fclose($handle);
  respond(400, ["success"=>false, "message"=>"Your account has no organisation_id"]);
}

$teacherClasses = [];
if ($actorRole === "teacher") {
  $teacherClasses = json_decode($actor["class"] ?? "[]", true);
  if (!is_array($teacherClasses) || empty($teacherClasses)) {
    fclose($handle);
    respond(403, ["success"=>false, "message"=>"Teacher has no assigned class"]);
  }
}

/* ---------------- PREPARED STATEMENTS ---------------- */

$checkEmail = $pdo->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");

$insertUser = $pdo->prepare("
  INSERT INTO users
    (first_name, last_name, email, password, role, class, organisation_id)
  VALUES
    (?, ?, ?, NULL, ?, ?, ?)
");

$insertToken = $pdo->prepare("
  INSERT INTO password_setup_tokens (user_id, token_hash, expires_at)
  VALUES (?, ?, ?)
");

/* ---------------- PROCESS CSV ---------------- */

$inserted = 0;
$skipped  = 0;
$errors   = [];
$rowNum   = 1;

while (($row = fgetcsv($handle)) !== false) {
  $rowNum++;

  $email = trim($row[$idx["email"]] ?? "");
  $first = trim($row[$idx["first_name"]] ?? "");
  $last  = trim($row[$idx["last_name"]] ?? "");
  $role  = strtolower(trim($row[$idx["role"]] ?? ""));
  $classRaw = isset($idx["class"]) ? trim($row[$idx["class"]] ?? "") : "";

  /* -------- BASIC VALIDATION -------- */

  if ($email === "" || $first === "" || $last === "" || $role === "") {
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Missing required fields"];
    continue;
  }

  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Invalid email"];
    continue;
  }

  /* -------- ROLE PERMISSIONS -------- */

  if ($actorRole === "principal" && in_array($role, ["administrator","principal"], true)) {
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Principal cannot create this role"];
    continue;
  }

  if ($actorRole === "teacher" && $role !== "student") {
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Teacher can upload students only"];
    continue;
  }

  /* -------- CLASS HANDLING -------- */

  $classJson = null;

  if ($actorRole === "teacher") {
    // force teacher class
    $classJson = json_encode($teacherClasses, JSON_UNESCAPED_UNICODE);
  } else {
    if ($classRaw !== "") {
      $decoded = json_decode($classRaw, true);
      if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
        $skipped++;
        $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"class must be JSON array"];
        continue;
      }
      $classJson = json_encode($decoded, JSON_UNESCAPED_UNICODE);
    }
  }

  /* -------- DUPLICATE EMAIL -------- */

  $checkEmail->execute([$email]);
  if ($checkEmail->fetch()) {
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Email already exists"];
    continue;
  }

  /* -------- ORGANISATION -------- */

  $organisationId = $actorRole === "administrator"
    ? ($row[$idx["organisation_id"]] ?? $actorOrg)
    : $actorOrg;

  /* -------- INSERT USER + TOKEN -------- */

  try {
    $pdo->beginTransaction();

    $insertUser->execute([
      $first,
      $last,
      $email,
      $role,
      $classJson,
      $organisationId
    ]);

    $userId = (int)$pdo->lastInsertId();

    $token = bin2hex(random_bytes(32));
    $tokenHash = hashToken($token);
    $expires = date("Y-m-d H:i:s", time() + 86400);

    $insertToken->execute([$userId, $tokenHash, $expires]);

    $pdo->commit();

    sendPasswordSetupEmail($email, "$first $last", $token);

    $inserted++;

  } catch (Exception $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    $skipped++;
    $errors[] = ["row"=>$rowNum, "email"=>$email, "error"=>"Database insert failed"];
  }
}

fclose($handle);

/* ---------------- RESPONSE ---------------- */

respond(200, [
  "success"=>true,
  "message"=>"Bulk upload completed",
  "summary"=>[
    "inserted"=>$inserted,
    "skipped"=>$skipped,
    "errors"=>count($errors)
  ],
  "error_details"=>$errors
]);
