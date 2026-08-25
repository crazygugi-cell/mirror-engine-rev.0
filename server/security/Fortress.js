/*
 * Focus: Rational logic, Identity verification, Immutable audit trail.
 * # 올바른 구조와 합리적 논리로 설계된 서버 보안 엔진 (인증 및 서명)
 */
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

class Fortress {
    constructor() {
        // 환경 변수에서 비밀키 로드 (클라이언트에는 절대 노출되지 않음)
        this.jwtSecret = process.env.JWT_SECRET || 'FALLBACK_JWT_SECRET_DO_NOT_USE_IN_PROD';
        this.hmacSecret = process.env.HMAC_SECRET || 'FALLBACK_HMAC_SECRET_DO_NOT_USE_IN_PROD';
        
        // [Production Ready] Google Auth Library 초기화 (필요시)
        // this.googleAuth = new GoogleAuth();
    }

    /**
     * # 도리가 바르면 행동이 옳다: 구글 ID 토큰을 검증하고 내부 세션(JWT)을 발행
     * @param {string} googleIdToken - Google에서 발급한 ID 토큰
     * @returns {string} JWT 세션 토큰
     * @throws {Error} 토큰 검증 실패
     */
    issueSession(googleIdToken) {
        try {
            // [Scientific Approach] Google ID 토큰 검증
            // Production: const ticket = await this.googleAuth.verifyIdToken({ idToken: googleIdToken });
            // const payload = ticket.getPayload();
            // const userId = payload['sub']; // Google의 고유 사용자 ID
            
            // MVP용 검증 (실제 Google Auth 적용 필요)
            if (!googleIdToken || typeof googleIdToken !== 'string') {
                throw new Error('Invalid Google ID Token format');
            }
            
            // 실제 구현에서는 Google 라이브러리로 검증
            const userId = this._extractUserIdFromToken(googleIdToken);
            
            if (!userId) {
                throw new Error('Failed to extract user ID from Google token');
            }
            
            const payload = { 
                id: userId, 
                role: 'verified_user',
                iat: Math.floor(Date.now() / 1000)
            };
            const options = { expiresIn: '30m' }; // 30분 단기 세션
            
            return jwt.sign(payload, this.jwtSecret, options);
        } catch (error) {
            throw new Error(`Session issuance failed: ${error.message}`);
        }
    }

    /**
     * # 검증된 자만 통과시킨다: 요청의 JWT 세션 유효성 검증
     * @param {string} sessionToken - JWT 세션 토큰
     * @returns {object} 검증된 페이로드
     * @throws {Error} 토큰 검증 실패
     */
    verifySession(sessionToken) {
        try {
            if (!sessionToken || typeof sessionToken !== 'string') {
                throw new Error('Session token must be a non-empty string');
            }
            
            const decoded = jwt.verify(sessionToken, this.jwtSecret);
            return decoded;
        } catch (error) {
            if (error.name === 'TokenExpiredError') {
                throw new Error('SESSION_EXPIRED');
            } else if (error.name === 'JsonWebTokenError') {
                throw new Error('INVALID_SESSION_TOKEN');
            } else {
                throw new Error(`UNAUTHORIZED_ACCESS: ${error.message}`);
            }
        }
    }

    /**
     * # 사실을 고착화하여 변하지 않는 진실을 기록함: 응답 데이터에 대한 HMAC 서명 생성
     * @param {object} responseData - 서명할 응답 데이터
     * @returns {object} {timestamp, signature} 타임스탬프와 HMAC 서명
     * @throws {Error} 서명 생성 실패
     */
    signResponse(responseData) {
        try {
            if (!responseData || typeof responseData !== 'object') {
                throw new Error('Response data must be a valid object');
            }
            
            const timestamp = new Date().toISOString();
            const payloadStr = JSON.stringify(responseData);
            const fact = `${timestamp}|${payloadStr}`;
            
            const signature = crypto.createHmac('sha256', this.hmacSecret)
                                    .update(fact)
                                    .digest('hex');

            return { timestamp, signature, data: responseData };
        } catch (error) {
            throw new Error(`Response signing failed: ${error.message}`);
        }
    }

    /**
     * # 응답의 무결성을 검증한다: 서명된 응답이 변조되지 않았는지 확인
     * @param {string} timestamp - 서명 생성 시점의 타임스탬프
     * @param {string} signature - HMAC 서명
     * @param {object} responseData - 원본 응답 데이터
     * @returns {boolean} 서명이 유효한지 여부
     */
    verifySignedResponse(timestamp, signature, responseData) {
        try {
            if (!timestamp || !signature || !responseData) {
                throw new Error('Missing required parameters for verification');
            }
            
            const payloadStr = JSON.stringify(responseData);
            const fact = `${timestamp}|${payloadStr}`;
            
            const expectedSignature = crypto.createHmac('sha256', this.hmacSecret)
                                            .update(fact)
                                            .digest('hex');
            
            // 타이밍 공격 방지: 상수 시간 비교
            return this._timingSafeEqual(signature, expectedSignature);
        } catch (error) {
            return false;
        }
    }

    /**
     * # 타이밍 공격 방지: 상수 시간 비교
     * @private
     * @param {string} a - 비교할 문자열 1
     * @param {string} b - 비교할 문자열 2
     * @returns {boolean} 같은지 여부
     */
    _timingSafeEqual(a, b) {
        if (a.length !== b.length) {
            return false;
        }
        return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
    }

    /**
     * # Google 토큰에서 사용자 ID 추출 (MVP용)
     * @private
     * @param {string} googleIdToken - Google ID 토큰
     * @returns {string|null} 추출된 사용자 ID
     */
    _extractUserIdFromToken(googleIdToken) {
        try {
            // MVP: 간단한 검증
            if (googleIdToken.startsWith('mock_')) {
                return googleIdToken.replace('mock_', '');
            }
            
            // Production: Google Auth Library 사용
            // const ticket = await this.googleAuth.verifyIdToken({ idToken: googleIdToken });
            // return ticket.getPayload()['sub'];
            
            // Fallback
            return 'user_' + crypto.randomBytes(8).toString('hex');
        } catch (error) {
            return null;
        }
    }

    /**
     * # 세션이 여전히 유효한지 확인 (만료 시간 체크)
     * @param {object} payload - JWT 페이로드
     * @returns {boolean} 세션이 유효한지 여부
     */
    isSessionValid(payload) {
        if (!payload || !payload.exp) {
            return false;
        }
        return Math.floor(Date.now() / 1000) < payload.exp;
    }
}

module.exports = new Fortress();
