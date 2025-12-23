<?php
require_once __DIR__ . "/../_auth.php";

$actor = requireAuth($pdo);
requireRole($actor, ["administrator"]);

if ($_SERVER["REQUEST_METHOD"] !== "POST") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$in = readJsonBody();

if (empty($in["user_id"])) {
  respond(400, ["success"=>false, "message"=>"Missing field: user_id"]);
}

$userId = (int)$in["user_id"];

// Check user exists and is inactive
$stmt = $pdo->prepare("
  SELECT id FROM users
  WHERE id = ? AND is_active = 0
  LIMIT 1
");
$stmt->execute([$userId]);

if (!$stmt->fetch()) {
  respond(404, ["success"=>false, "message"=>"User not found or already active"]);
}

// Restore user
$pdo->prepare("
  UPDATE users SET is_active = 1 WHERE id = ?
")->execute([$userId]);

respond(200, [
  "success"=>true,
  "message"=>"User restored successfully",
  "data"=>[
    "user_id"=>$userId
  ]
]);
