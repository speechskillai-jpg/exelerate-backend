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

// ensure exists and active
$chk = $pdo->prepare("SELECT id FROM organisation_licenses WHERE id = ? AND is_active = 1 LIMIT 1");
$chk->execute([$orgId]);
if (!$chk->fetch()) {
  respond(404, ["success"=>false, "message"=>"Organisation not found or already inactive"]);
}

try {
  $pdo->beginTransaction();

  // Soft delete organisation
  $pdo->prepare("UPDATE organisation_licenses SET is_active = 0 WHERE id = ?")->execute([$orgId]);

  // Optional: also disable all users under this org (recommended)
  $pdo->prepare("UPDATE users SET is_active = 0 WHERE organisation_id = ?")->execute([$orgId]);

  // Optional: revoke tokens for those users (recommended)
  $pdo->prepare("
    DELETE t FROM api_tokens t
    JOIN users u ON u.id = t.user_id
    WHERE u.organisation_id = ?
  ")->execute([$orgId]);

  $pdo->commit();

} catch (Exception $e) {
  if ($pdo->inTransaction()) $pdo->rollBack();
  respond(500, ["success"=>false, "message"=>"Failed to delete organisation"]);
}

respond(200, [
  "success"=>true,
  "message"=>"Organisation deleted (soft delete)",
  "data"=>["organisation_id"=>$orgId]
]);
