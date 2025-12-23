<?php
require_once __DIR__ . "/../_auth.php";

$user = requireAuth($pdo);

if ($_SERVER["REQUEST_METHOD"] !== "GET") {
  respond(405, ["success"=>false, "message"=>"Method not allowed"]);
}

$class = null;
if (!empty($user["class"])) {
  $decoded = json_decode($user["class"], true);
  if (json_last_error() === JSON_ERROR_NONE) {
    $class = $decoded;
  }
}

respond(200, [
  "success" => true,
  "data" => [
    "id" => (int)$user["id"],
    "first_name" => $user["first_name"] ?? null,
    "last_name" => $user["last_name"] ?? null,
    "email" => $user["email"],
    "role" => $user["role"],
    "organisation_id" => $user["organisation_id"],
    "class" => $class,
    "is_active" => (int)($user["is_active"] ?? 1),
    "created_at" => $user["created_at"] ?? null
  ]
]);
