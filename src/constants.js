export const COOKIES = Symbol('cookies');
export const MAX_COOKIE_SIZE = 4096;
export const REGENERATED_SESSION_ID = Symbol('regenerated_session_id');
export const SESSION = Symbol('session');
export const SESSION_ID = Symbol('session_id');
/**
 * Id of the session that was read from the custom store, if any
 */
export const STORED_SESSION_ID = Symbol('stored_session_id');
/**
 * Session that was read from the custom store and a copy of its data at that time, if any
 */
export const STORED_SESSION = Symbol('stored_session');
/**
 * Set when another request ended the session while this one was handled
 */
export const SESSION_ENDED = Symbol('session_ended');
/**
 * Session store api pointer
 */
export const SESSION_STORE = Symbol('session store');
export const SET_SESSION_COOKIE = Symbol('set cookies');
export const SKIP_SILENT_LOGIN_COOKIE_NAME = 'skipSilentLogin';
export const BASE_URL_AUTODETECT = 'autodetect';
