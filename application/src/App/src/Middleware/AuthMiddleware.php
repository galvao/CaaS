<?php
declare(strict_types = 1);

namespace App\Middleware;

use \DateTimeImmutable;
use \DateInterval;

use Laminas\{
    Db\Adapter\Adapter,
    Db\Sql\Predicate\Predicate,
    Diactoros\Response\EmptyResponse,
};

use LaminasDbCompanion\DataGateway;

use Psr\Http\{
    Message\ResponseInterface,
    Message\ServerRequestInterface,
    Server\MiddlewareInterface,
    Server\RequestHandlerInterface,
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

use Symfony\Component\Uid\Uuid;

use App\{
    Model\Access,
    Model\Token,
    Service\LogService as Log,
    Service\TokenService,
};

class AuthMiddleware implements MiddlewareInterface
{
    private $dbAdapter;

    public function __construct($db)
    {
        $this->dbAdapter = $db;
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $log = Log::getLog();

        $napTime = random_int((int)$_ENV['PUBLIC_THROTTLE_MIN'], (int)$_ENV['PUBLIC_THROTTLE_MAX']);

        if ($request->getRequestTarget() === '/v1/signup') {
            sleep($napTime);
            return $handler->handle($request);
        }

        $headers = $request->getHeaders();

        $key = $headers['caas-key'][0];
        $password = $headers['caas-credential'][0];

        $now = new DateTimeImmutable();

        if (empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $ipAddr = $_SERVER['REMOTE_ADDR'];
        } else {
            $ipAddr = $_SERVER['HTTP_X_FORWARDED_FOR'];
        }

        if (empty($ipAddr)) {
            $log->warn('Access attempt without IP.');
            return new EmptyResponse(401, ['caas-reason' => 'No IP address to signup.']);
        }

        if (filter_var($ipAddr, FILTER_VALIDATE_IP) == false) {
            $log->warn('Access attempt with invalid IP.');
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $data = new Access([
            'ip_address' => bin2hex(
                sodium_crypto_secretbox(
                    $ipAddr,
                    hex2bin($_ENV['API_CRYPTO_NONCE']),
                    hex2bin($_ENV['API_CRYPTO_KEY'])
                )
            ),
        ]);

        $dgw = new DataGateway($this->dbAdapter);

        $recordSet = $dgw->fetch(
            $data,
            null,
            new Predicate()->equalTo('ip_address', $data->ip_address),
        );

        if (count($recordSet) === 0) {
            $log->warn('After access query, access attempt with invalid IP.');
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $record = $recordSet[0];

        $data = new Token([
            'access_id' => $record->id,
        ]);

        $recordSet = $dgw->fetch(
            $data,
            null,
            new Predicate()->equalTo('access_id', $data->access_id),
        );

        if (count($recordSet) !== 1) {
            $log->warn('After token query, access attempt with invalid IP.');
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $record = $recordSet[0];

        if (!password_verify($key, $record->key_string)) {
            $log->warn('Invalid login attempt with wrong key.');
            return new EmptyResponse(401, ['caas-reason' => 'Invalid access key and/or password.']);
        }

        if (!password_verify($password, $record->password)) {
            $log->warn('Invalid login attempt with wrong password.');
            return new EmptyResponse(401, ['caas-reason' => 'Invalid access key and/or password.']);
        }

        $expirationDate = DateTimeImmutable::createFromFormat($_ENV['DATETIME_FORMAT'], $record->expires_at);

        if ($request->getRequestTarget() === '/v1/token') {
            if ((int)$record->usage >= (int)$_ENV['USAGE_LIMIT'] or $expirationDate < $now) {
                sleep($napTime);
                return $handler->handle($request);
            } else {
                $log->warn('Invalid token for renewal.');
                return new EmptyResponse(406, ['caas-reason' => 'Token is not acceptable for renewal.']);
            }
        }

        $key = SymmetricKey::fromEncodedString($key);

        $token = new TokenService($ipAddr, $key, $expirationDate);

        if ($token->isValid($record->contents) === false) {
            $log->info('Invalid or Expired Token.');
            return new EmptyResponse(403, ['caas-reason' => 'Invalid or expired token. Get a new one at /v1/token.']);
        }


        if ((int)$record->usage >= $_ENV['USAGE_LIMIT']) {
            $log->info('Usage limit reached.');
            return new EmptyResponse(429, ['caas-reason' => 'Usage limit reached. Get a new token at /v1/token']);
        }

        if ($expirationDate <= $now) {
            $ttw = ($expirationDate->diff($now))->format('%H') * 60;

            $log->info('Expired token.');
            return new EmptyResponse(412, ['caas-reason' => 'Token expired. Get a new one at /v1/token']);
        }

        return $handler->handle($request);
    }
}

