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
    Handler\SignupHandler,
    Model\Access,
    Model\Token,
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
        if ($request->getRequestTarget() === '/v1/signup' or $request->getRequestTarget() === '/v1/token') {
            $napTime = random_int((int)$_ENV['PUBLIC_THROTTLE_MIN'], (int)$_ENV['PUBLIC_THROTTLE_MAX']);
            sleep($napTime);
            return $handler->handle($request);
        }

        $headers = $request->getHeaders();

        $key = $headers['caas-key'][0];

        $password = $headers['caas-credential'][0];

        if (empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $ipAddr = $_SERVER['REMOTE_ADDR'];
        } else {
            $ipAddr = $_SERVER['HTTP_X_FORWARDED_FOR'];
        }

        if (empty($ipAddr)) {
            return new EmptyResponse(401, ['caas-reason' => 'No IP address to signup.']);
        }

        if (filter_var($ipAddr, FILTER_VALIDATE_IP) == false) {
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
            return new EmptyResponse(401, ['caas-reason' => 'Invalid IP address.']);
        }

        $record = $recordSet[0];

        if (!password_verify($key, $record->key_string)) {
            return new EmptyResponse(401, ['caas-reason' => 'Invalid access key and/or password.']);
        }

        if (!password_verify($password, $record->password)) {
            return new EmptyResponse(401, ['caas-reason' => 'Invalid access key and/or password.']);
        }


        if ($request->getRequestTarget() === '/v1/token') {
            $napTime = random_int((int)$_ENV['PUBLIC_THROTTLE_MIN'], (int)$_ENV['PUBLIC_THROTTLE_MAX']);
            sleep($napTime);
            return $handler->handle($request);
        }

        $key = SymmetricKey::fromEncodedString($key);

        $token = new TokenService($ipAddr, $record->contents, $key);

        if ($token->isValid($record->contents) === false) {
            return new EmptyResponse(403, ['caas-reason' => 'Invalid or expired token. Try renewing it at /v1/token.']);
        }


        $now = new DateTimeImmutable();

        if ((int)$record->usage >= $_ENV['USAGE_LIMIT']) {
            $renewalDate = $now->add(new DateInterval($_ENV['USAGE_WATING_TIME']));
            $ttw = ($renewalDate->diff($now))->format('%H') * 60;

            return new EmptyResponse(429, ['Retry-After' => $ttw]);
        }

        $expirationDate = DateTimeImmutable::createFromFormat(SignupHandler::DTF, $record->expires_at);

        if ($expirationDate <= $now) {
            $ttw = ($expirationDate->diff($now))->format('%H') * 60;

            return new EmptyResponse(412, ['Retry-After' => $ttw]);
        }

        $recordSet = $dgw->fetch(
            new Token(),
            null,

        );

        return $handler->handle($request);
    }
}

