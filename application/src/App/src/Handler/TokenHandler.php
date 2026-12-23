<?php

declare(strict_types=1);

namespace App\Handler;

use \DateInterval;
use \DateTimeImmutable;
use \Exception;

use Laminas\{
    Db\Adapter\Adapter,
    Db\Sql\Sql,
    Db\Sql\Predicate\Predicate,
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

use ParagonIE\Paseto\{
    Exception\PasetoException,
    JsonToken,
    Keys\Base\SymmetricKey,
    Keys\Base\AsymmetricSecretKey,
    Parser,
    Protocol\Version6,
    ProtocolCollection,
    Purpose,
    Rules\IssuedBy,
    Rules\ValidAt,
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

final class TokenHandler implements RequestHandlerInterface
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

        $ipAddr = bin2hex(
                sodium_crypto_secretbox(
                    $ipAddr,
                    hex2bin($_ENV['API_CRYPTO_NONCE']),
                    hex2bin($_ENV['API_CRYPTO_KEY'])
                )
            );

        $data = new Access([
            'ip_address' => $ipAddr,
        ]);

        $dgw = new DataGateway($this->dbAdapter, true);

        $recordSet = $dgw->fetch(
            $data,
            null,
            new Predicate()->equalTo('ip_address', $ipAddr),
        );

        if (count($recordSet) !== 1) {
            $log->warning('Attempt to fetch Token for renewal failed: access not found');
            return new EmptyResponse(403, ['caas-reason' => 'Invalid access.']);
        }

        $record = $recordSet[0];

        $intermediary = new Token([
            'access_id' => $record->id,
        ]);

        $recordSet = $dgw->fetch(
            $intermediary,
            null,
            new Predicate()->equalTo('access_id', $record->id),
        );

        if (count($recordSet) !== 1) {
            $log->warning('Attempt to fetch Token for renewal failed: token not found');
            return new EmptyResponse(403, ['caas-reason' => 'Invalid access.']);
        }

        $record = $recordSet[0];

        $accessId = $record->access_id;

        $token = new TokenService($ipAddr);

        $secondaryData = new Token([
            'access_id' => $accessId,
            'key_string' => password_hash($token->getKey()->encode(), PASSWORD_ARGON2ID),
            'contents' => (string)$token->getToken(),
            'usage' => 0,
            'updated_at' => $now->format($_ENV['DATETIME_FORMAT']),
            'expires_at' => $expires->format($_ENV['DATETIME_FORMAT']),
        ]);

        try {
            $dgw->update(
                $secondaryData,
                null,
                new Predicate()->equalTo('access_id', $accessId),
            );
        } catch (Exception $e) {
            $log->warning('Couldn\'t update Token for renewal.');
            return new EmptyResponse(500, ['caas-reason' => $e->getMessage()]);
        }

        $log->warning('Token renewed.');
        return new EmptyResponse(204, [
            'caas-key' => $token->getKey()->encode(),
            'caas-reason' => 'Token renewed until: ' . $expires->format($_ENV['DATETIME_FORMAT']),
        ]);
    }
}
