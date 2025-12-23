<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$in = readJsonBody();

if (empty($in["organisation_id"])) {
  respond(400, ["success"=>false, "message"=>"Missing field: organisation_id"]);
}

$orgId = (int)$in["organisation_id"];

// ensure exists and inactive
$chk = $pdo->prepare("SELECT id FROM organisation_licenses WHERE id = ? AND is_active = 0 LIMIT 1");
$chk->execute([$orgId]);
if (!$chk->fetch()) {
  respond(404, ["success"=>false, "message"=>"Organisation not found or already active"]);
}

try {
  $pdo->beginTransaction();

  // Restore organisation
  $pdo->prepare("UPDATE organisation_licenses SET is_active = 1 WHERE id = ?")->execute([$orgId]);

  // Optional: restore all users under this org
  $pdo->prepare("UPDATE users SET is_active = 1 WHERE organisation_id = ?")->execute([$orgId]);

  $pdo->commit();

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success"=>false, "message"=>"Failed to restore organisation"]);
}

respond(200, [
  "success"=>true,
  "message"=>"Organisation restored successfully",
  "data"=>["organisation_id"=>$orgId]
]);
