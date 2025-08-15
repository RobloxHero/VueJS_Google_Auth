import axios from 'axios'
import qs from 'qs'
import router from '../../router'
import { CognitoAccessToken, CognitoIdToken, CognitoRefreshToken, CognitoUser, CognitoUserSession, CognitoUserPool } from 'amazon-cognito-identity-js'

var poolData = {
  UserPoolId: process.env.VUE_APP_POOL_ID,
  ClientId: process.env.VUE_APP_CLIENT_ID
};
var userPool = new CognitoUserPool(poolData)

export default {
  
  async signIn ({ dispatch, commit, state }, code) {
    try {
      if (state.cognitoUser != null) {
        var cognitoUser = userPool.getCurrentUser()
        commit('setCognitoUser', cognitoUser)
        await dispatch('getSession')
      } else {
        let encodedString = btoa(`${process.env.VUE_APP_CLIENT_ID}:${process.env.VUE_APP_CLIENT_SECRET}`)
        let config = {
          url: 'https://pbis.auth.us-east-2.amazoncognito.com/oauth2/token',
          method: 'post',
          headers: {'Content-Type' : 'application/x-www-form-urlencoded', 'Authorization': 'Basic '+encodedString},
          data: qs.stringify({
            grant_type: 'authorization_code',
            code: code,
            scope:'email+openid+profile',
            client_id: process.env.VUE_APP_CLIENT_ID,
            redirect_uri: process.env.VUE_APP_REDIRECT_URL
          })
        }
        let tokenResponse = await axios.request(config)
        let AccessToken = new CognitoAccessToken({AccessToken: tokenResponse.data.access_token})
        let IdToken = new CognitoIdToken({IdToken: tokenResponse.data.id_token})
        let RefreshToken = new CognitoRefreshToken({RefreshToken: tokenResponse.data.refresh_token})
        const sessionData = { AccessToken, IdToken, RefreshToken}
        commit('setUserClaims', IdToken.payload)
        var userData = {
          Username: state.userClaims['cognito:username'],
          Pool: userPool
        };
        const cognitoUser = new CognitoUser(userData)
        const userSession = new CognitoUserSession(sessionData)
        cognitoUser.setSignInUserSession(userSession)
        commit('setCognitoUser', cognitoUser)
        await dispatch('getSession')
        router.push('/')
      }
    } catch (e) {
      router.replace('signin')
      commit('logout', e)
    }
  },
  async checkUser({ dispatch, commit }) {
    var cognitoUser = userPool.getCurrentUser()
    if(!cognitoUser) {
      commit('setCognitoUser', null)
    } else {
      commit('setCognitoUser', cognitoUser)
      await dispatch('getSession')
    }
  },
  getSession({ dispatch, commit, state }) {
    return new Promise((resolve, reject) => {
      if (!state.cognitoUser) {reject('no user')}
      state.cognitoUser.getSession((err, session) => {
        if(err) {
          dispatch('signout')
          reject(err)
        }
        commit('setUserClaims', session.idToken.payload)
        commit('setSession', session)
        resolve()
      })
    })
  },
  async checkToken({ dispatch, state }) {
    if(state.userClaims != null) {
      let now = Date.now() / 1000
      if (state.userClaims.exp <= now) {
        await dispatch('refreshSession')
      }
    }
  },
  async refreshSession({dispatch, commit, state}) {
    if(!state.cognitoUser || !state.session ) {
      commit('setSession', null)
      dispatch('signOut')
    } else {
      try {
        let config = {
          url: 'https://cognito-idp.us-east-2.amazonaws.com/',
          method: 'post',
          headers: { 
            "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth",
            "Content-Type": "application/x-amz-json-1.1"
          },
          data: {
            ClientId: process.env.VUE_APP_CLIENT_ID,
            AuthFlow: 'REFRESH_TOKEN',
            AuthParameters: {
              REFRESH_TOKEN: state.session.refreshToken.token,
              SECRET_HASH: process.env.VUE_APP_CLIENT_SECRET
            }
          }
        }
        let tokenData = await axios.request(config)
        let tokenResponse = tokenData.data.AuthenticationResult
        let AccessToken = new CognitoAccessToken({AccessToken: tokenResponse.AccessToken})
        let IdToken = new CognitoIdToken({IdToken: tokenResponse.IdToken})
        let RefreshToken = new CognitoRefreshToken({RefreshToken: state.session.refreshToken.token})
        const sessionData = { AccessToken, IdToken, RefreshToken}
        commit('setUserClaims', IdToken.payload)
        var userData = {
          Username: state.userClaims['cognito:username'],
          Pool: userPool
        };
        const cognitoUser = new CognitoUser(userData)
        const userSession = new CognitoUserSession(sessionData)
        cognitoUser.setSignInUserSession(userSession)
        commit('setCognitoUser', cognitoUser)
        await dispatch('getSession')
      } catch (e) {
        commit('setSession', null)
        dispatch('signOut', e)
      }
    }
  },
  signOut({ commit}) {
    var cognitoUser = userPool.getCurrentUser()
    if (cognitoUser) {
      cognitoUser.signOut()
      commit('logout')
      router.replace('signin')
    } else {
      commit('logout')
      router.replace('signin')
    }
  }
}