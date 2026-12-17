import { GoogleLogin } from '@react-oauth/google';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { getHomePath } from '../utils/roles';

export const GOOGLE_CLIENT_ID = import.meta.env.VITE_GOOGLE_CLIENT_ID;

// "or" divider plus the Google button. Renders nothing when
// VITE_GOOGLE_CLIENT_ID is not set, so the app still works without Google.
function GoogleSignInButton({ onError, text = 'continue_with' }) {
    const navigate = useNavigate();
    const { loginWithGoogle } = useAuth();

    if (!GOOGLE_CLIENT_ID) {
        return null;
    }

    const handleSuccess = async (response) => {
        try {
            const user = await loginWithGoogle(response.credential);
            navigate(getHomePath(user.role));
        } catch (err) {
            onError(
                err.response?.data?.message ||
                'Google sign-in failed. Please try again.'
            );
        }
    };

    return (
        <>
            <div className="auth-divider"><span>or</span></div>

            <div className="google-button">
                <GoogleLogin
                    onSuccess={handleSuccess}
                    onError={() => onError('Google sign-in failed. Please try again.')}
                    text={text}
                    shape="rectangular"
                    width="320"
                />
            </div>
        </>
    );
}

export default GoogleSignInButton;
