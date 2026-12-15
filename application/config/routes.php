<?php

declare(strict_types=1);

use App\Handler\{
    DecryptHandler,
    EncryptHandler,
    HashHandler,
    SignupHandler,
    TokenHandler,
};
use Mezzio\{
    Application,
    MiddlewareFactory,
};
use Psr\Container\ContainerInterface;

$rawVersion = trim(file_get_contents(__DIR__ . '/../../VERSION'));
$version = substr($rawVersion, 0, strpos($rawVersion, '.'));

return static function (Application $app, MiddlewareFactory $factory, ContainerInterface $container) use ($version): void {
    $app->post("/v$version/decrypt", DecryptHandler::class, 'decrypt');
    $app->post("/v$version/encrypt", EncryptHandler::class, 'encrypt');
    $app->post("/v$version/hash", HashHandler::class, 'hash');
    $app->post("/v$version/signup", SignupHandler::class, 'signup');
    $app->post("/v$version/token", TokenHandler::class, 'token');
};
