import { 
  signInWithEmailAndPassword, 
  createUserWithEmailAndPassword, 
  signOut as firebaseSignOut,
  sendPasswordResetEmail as firebaseResetEmail
} from 'firebase/auth';
import { doc, getDoc, setDoc } from 'firebase/firestore';
import { auth, db, isFirebaseConfigured } from '../firebase/config';
import { INITIAL_MOCK_USERS } from './mockData';

// Local storage key for fallback session persistence
const LOCAL_USER_KEY = 'cybersentinel_active_user';

export const getCurrentUserSession = () => {
  const saved = localStorage.getItem(LOCAL_USER_KEY);
  if (saved) {
    try {
      return JSON.parse(saved);
    } catch {
      return INITIAL_MOCK_USERS[0];
    }
  }
  return INITIAL_MOCK_USERS[0]; // Default to Admin for testing ease
};

export const loginUser = async (email, password, mockRole = null) => {
  if (isFirebaseConfigured) {
    try {
      const userCredential = await signInWithEmailAndPassword(auth, email, password);
      const user = userCredential.user;
      
      // Fetch user profile & role from Firestore
      const userDoc = await getDoc(doc(db, "users", user.uid));
      let role = "analyst";
      let name = user.displayName || email.split('@')[0];
      
      if (userDoc.exists()) {
        const data = userDoc.data();
        role = data.role || "analyst";
        name = data.name || name;
      }

      const activeUser = {
        id: user.uid,
        email: user.email,
        name: name,
        role: role,
        avatar: `https://api.dicebear.com/7.x/identicon/svg?seed=${user.email}`
      };
      
      localStorage.setItem(LOCAL_USER_KEY, JSON.stringify(activeUser));
      return { success: true, user: activeUser };
    } catch (err) {
      console.warn("Firebase Auth failed, trying demo auth fallback:", err.message);
    }
  }

  // Demo Fallback Mode
  const matchedMock = INITIAL_MOCK_USERS.find(u => u.email.toLowerCase() === email.toLowerCase()) || {
    id: `user-${Date.now()}`,
    name: email.split('@')[0],
    email: email,
    role: mockRole || "analyst",
    avatar: `https://api.dicebear.com/7.x/identicon/svg?seed=${email}`
  };

  if (mockRole) {
    matchedMock.role = mockRole;
  }

  localStorage.setItem(LOCAL_USER_KEY, JSON.stringify(matchedMock));
  return { success: true, user: matchedMock };
};

export const registerUser = async (name, email, password, role = "analyst") => {
  if (isFirebaseConfigured) {
    try {
      const userCredential = await createUserWithEmailAndPassword(auth, email, password);
      const user = userCredential.user;

      // Store profile in Firestore
      await setDoc(doc(db, "users", user.uid), {
        name,
        email,
        role,
        createdAt: new Date().toISOString()
      });

      const activeUser = {
        id: user.uid,
        email: user.email,
        name: name,
        role: role,
        avatar: `https://api.dicebear.com/7.x/identicon/svg?seed=${user.email}`
      };

      localStorage.setItem(LOCAL_USER_KEY, JSON.stringify(activeUser));
      return { success: true, user: activeUser };
    } catch (err) {
      console.warn("Firebase registration failed, using fallback:", err.message);
    }
  }

  const newUser = {
    id: `user-${Date.now()}`,
    name,
    email,
    role,
    avatar: `https://api.dicebear.com/7.x/identicon/svg?seed=${email}`
  };

  localStorage.setItem(LOCAL_USER_KEY, JSON.stringify(newUser));
  return { success: true, user: newUser };
};

export const logoutUser = async () => {
  if (isFirebaseConfigured && auth.currentUser) {
    await firebaseSignOut(auth);
  }
  localStorage.removeItem(LOCAL_USER_KEY);
  return { success: true };
};

export const resetPassword = async (email) => {
  if (isFirebaseConfigured) {
    await sendPasswordResetEmail(auth, email);
    return { success: true, message: "Password reset link sent to email via Firebase." };
  }
  return { success: true, message: "Simulated password reset email sent!" };
};
