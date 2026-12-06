use strict;
use warnings;

use Digest::SHA qw(hmac_sha256);
use JSON::XS qw(encode_json);
use MIME::Base64 qw(decode_base64url encode_base64url);
use Test::More;

use Rex::Repositorio::JWT;

my $secret = '0123456789abcdef0123456789abcdef';
my $jti    = '0123456789abcdef0123456789abcdef';
my $now    = 1_765_000_000;

my $token = Rex::Repositorio::JWT->encode({
  sub   => 'maintainer',
  jti   => $jti,
  scope => 'infrastructure',
  iat   => $now,
  exp   => $now + 3600,
}, $secret);

like($token, qr/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/, 'encoded compact 3-part JWT');

my $decoded = Rex::Repositorio::JWT->decode($token, $secret, now => $now + 10);
is_deeply($decoded, {
  iss   => 'repositorio',
  sub   => 'maintainer',
  jti   => $jti,
  scope => 'infrastructure',
  iat   => $now,
  exp   => $now + 3600,
}, 'decoded valid HS256 JWT');

is(Rex::Repositorio::JWT->decode($token, 'wrong-secret-0123456789abcdef012345', now => $now + 10),
  undef, 'wrong signing secret rejected');

my ($h, $p, $s) = split /\./, $token;
my $tampered_payload = encode_base64url(encode_json({
  iss   => 'repositorio',
  sub   => 'maintainer',
  jti   => $jti,
  scope => 'admin',
  iat   => $now,
  exp   => $now + 3600,
}));
is(Rex::Repositorio::JWT->decode("$h.$tampered_payload.$s", $secret, now => $now + 10),
  undef, 'tampered payload rejected');

my $alg_none_hdr = encode_base64url(encode_json({alg => 'none', typ => 'JWT'}));
my $alg_none_sig = encode_base64url(hmac_sha256("$alg_none_hdr.$p", $secret));
is(Rex::Repositorio::JWT->decode("$alg_none_hdr.$p.$alg_none_sig", $secret, now => $now + 10),
  undef, 'alg=none rejected even if signed');

my $alg_384_hdr = encode_base64url(encode_json({alg => 'HS384', typ => 'JWT'}));
my $alg_384_sig = encode_base64url(hmac_sha256("$alg_384_hdr.$p", $secret));
is(Rex::Repositorio::JWT->decode("$alg_384_hdr.$p.$alg_384_sig", $secret, now => $now + 10),
  undef, 'non-HS256 algorithm rejected');

is(Rex::Repositorio::JWT->decode($token, $secret, now => $now + 3600),
  undef, 'expired JWT (exp == now) rejected');

my $future_nbf = Rex::Repositorio::JWT->encode({
  sub   => 'maintainer',
  jti   => $jti,
  scope => 'admin',
  iat   => $now,
  nbf   => $now + 120,
  exp   => $now + 3600,
}, $secret);
is(Rex::Repositorio::JWT->decode($future_nbf, $secret, now => $now + 10),
  undef, 'token before nbf rejected');
ok(Rex::Repositorio::JWT->decode($future_nbf, $secret, now => $now + 120),
  'token at nbf accepted');

is(Rex::Repositorio::JWT->decode("$h.$p", $secret, now => $now), undef, 'missing signature segment rejected');
is(Rex::Repositorio::JWT->decode("not-a-jwt", $secret, now => $now), undef, 'malformed token rejected');

eval { Rex::Repositorio::JWT->encode({sub => 'a', jti => $jti, scope => 'admin', iat => $now, exp => $now + 10}, 'short') };
like($@, qr/at least 32 bytes/, 'short secret rejected on encode');

eval { Rex::Repositorio::JWT->encode({sub => 'a', jti => $jti, scope => 'unknown', iat => $now, exp => $now + 10}, $secret) };
like($@, qr/Invalid JWT scope/, 'unknown scope rejected on encode');

done_testing();
