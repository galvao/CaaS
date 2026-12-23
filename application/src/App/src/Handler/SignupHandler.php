<?php

declare(strict_types=1);

namespace App\Handler;

use \DateInterval;
use \DateTimeImmutable;
use \Exception;

use Laminas\{
    Db\Adapter\Adapter,
    Diactoros\Response\EmptyResponse,
    Diactoros\Response\JsonResponse,
    ServiceManager\ServiceManager,
};

use LaminasDbCompanion\{
    DataGateway,
    Abstraction\ModelAbstraction,
};

use Mezzio\Router\{
    LaminasRouter,
    RouterInterface,
};

use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\RequestHandlerInterface,
};

use Symfony\Component\Uid\Uuid;

use App\{
    Model\Access,
    Model\Token,
    Service\LogService as Log,
    Service\TokenService,
};

final class SignupHandler implements RequestHandlerInterface
{
    public function __construct(
        private readonly string $containerName,
        private readonly RouterInterface $router,
        private readonly Adapter $dbAdapter
    ) {
        ModelAbstraction::$useDateTime = false;
    }

    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $log = Log::getLog();
        $responseHeaders = [];

        $now = new DateTimeImmutable();
        $expires = $now->add(new DateInterval($_ENV['TOKEN_TTL']));

        $ipAddr = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'];

        $data = new Access([
            'ip_address' => bin2hex(
                sodium_crypto_secretbox(
                    $ipAddr,
                    hex2bin($_ENV['API_CRYPTO_NONCE']),
                    hex2bin($_ENV['API_CRYPTO_KEY'])
                )
            ),
            'created_at' => $now->format($_ENV['DATETIME_FORMAT']),
        ]);

        unset($data->id);

        $dgw = new DataGateway($this->dbAdapter, true);

        try {
            $dgw->insert($data, null);
            $accessId = (int)$this->dbAdapter->getDriver()->getLastGeneratedValue('access_id_seq');
        } catch (Exception $e) {
            $log->error('Couldn\'t insert a new access:' . PHP_EOL . $e->getMessage());
            return new EmptyResponse(500, [
                'caas-reason' => 'Couldn\'t resgister your access.',
            ]);
        }

        $token = new TokenService($ipAddr, null, null, $expires);

        $responseHeaders['caas-key'] = $token->getKey()->encode();
        $responseHeaders['caas-credential'] = sodium_bin2base64(random_bytes(16), SODIUM_BASE64_VARIANT_ORIGINAL);

        $secondaryData = new Token([
            'access_id' => $accessId,
            'key_string' => password_hash($responseHeaders['caas-key'], PASSWORD_ARGON2ID),
            'password' => password_hash($responseHeaders['caas-credential'], PASSWORD_ARGON2ID),
            'contents' => (string)$token->getToken(),
            'usage' => 0,
            'created_at' => $now->format($_ENV['DATETIME_FORMAT']),
            'expires_at' => $expires->format($_ENV['DATETIME_FORMAT']),
        ]);

        try {
            $dgw->insert($secondaryData);
        } catch (Exception $e) {
            $log->error('Couldn\'t insert a new token:' . PHP_EOL . $e->getMessage());
            return new EmptyResponse(500, [
                'caas-reason' => 'Couldn\'t resgister your access key.',
            ]);
        }

        $log->info('New signup registered.');
        return new EmptyResponse(201, $responseHeaders);
    }
}
